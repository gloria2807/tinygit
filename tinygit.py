
#!/usr/bin/env python3
# tinygit: a Git-compatible version control tool that also audits history for leaked secrets.
# Python standard library only. It reads and writes real Git repositories (SHA-1 or SHA-256,
# loose objects and packfiles), so real Git and tinygit can work on the same repository.
import difflib, functools, glob, hashlib, http.server, math, mmap, os, re, struct, sys, time, zlib
from pathlib import Path

# Keep the Git metadata directory and packfile lookup cache in one place.
# PACKS maps object IDs to their already-open memory-mapped packfile and object offset.
# Reusing these mappings avoids repeatedly loading large pack indexes during history traversal.
G = ".git"
PACKS = {}  # object id -> (memory-mapped packfile, offset); filled on first lookup


# Keep command-line failures concise and consistently prefixed for both people and scripts.
# Using one exit path gives every command a predictable error format and non-zero status.
def die(msg):
    sys.exit(f"tinygit: {msg}")


# Centralise .git path construction so object and reference operations share one layout.
# This keeps paths relative to the repository metadata directory instead of duplicating strings.
def path(*parts):
    return os.path.join(G, *parts)


# Select the repository hash format once; Git object IDs depend on hashing the complete object header and body.
# Caching matters because object reads and writes call this repeatedly during a single command.
@functools.lru_cache(maxsize=None)
def algo():
    # Repositories made with --object-format=sha256 announce it in .git/config.
    # Existing repositories without that extension use Git's traditional SHA-1 format.
    config = Path(path("config"))
    return hashlib.sha256 if config.exists() and "sha256" in config.read_text() else hashlib.sha1


# ---- object store: loose objects and packfiles ----------------------------

# Git identifies an object by hashing its type, byte length, NUL separator and payload.
# Including the header is essential: identical bytes stored as different object types have different IDs.
def write_obj(kind, data):
    raw = f"{kind} {len(data)}".encode() + b"\0" + data
    sha = algo()(raw).hexdigest()
    dest = path("objects", sha[:2], sha[2:])
    if not os.path.exists(dest):
        # Git loose objects are compressed and split into two directory levels by object ID.
        # Avoid rewriting an object that is already present because objects are content-addressed.
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        Path(dest).write_bytes(zlib.compress(raw))
    return sha


# Prefer loose objects, then fall back to the pack index so packed repositories remain readable.
# Loose objects are simpler to read; packed objects require index lookup and delta reconstruction.
def read_obj(sha):
    loose = Path(path("objects", sha[:2], sha[2:]))
    if loose.exists():
        raw = zlib.decompress(loose.read_bytes())
        # Recalculate the ID after decompression so damaged or incorrectly named objects are rejected.
        if algo()(raw).hexdigest() != sha:
            raise ValueError(f"object {sha[:7]} is corrupt")
        head, _, data = raw.partition(b"\0")
        return head.split(b" ")[0].decode(), data
    # A packed object is resolved through the shared index cache rather than treated as a missing object.
    if sha in pack_index():
        return pack_object(*PACKS[sha])
    raise ValueError(f"object {sha[:7]} not found")


# Build one in-memory lookup from object ID to packfile offset; later reads avoid rescanning index files.
# Git pack indexes contain sorted object IDs, checksums and offsets that point into the matching packfile.
def pack_index():
    if PACKS:
        return PACKS
    # The repository's hash algorithm determines the byte width of every object ID in the index.
    size = algo()().digest_size
    for idx in glob.glob(path("objects", "pack", "*.idx")):
        data = Path(idx).read_bytes()
        # The final entry in Git's 256-slot fanout table stores the total number of indexed objects.
        count = struct.unpack(">I", data[1028:1032])[0]  # last fanout slot = number of objects
        # The object ID table and CRC table come before the 32-bit offset table.
        table = 1032 + count * (size + 4)  # skip the sorted ids and their CRCs
        with open(idx[:-3] + "pack", "rb") as handle:  # the mapping stays valid after the handle closes
            # Memory mapping lets the pack decoder read only the required regions of a potentially large file.
            pack = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
        # Pair each sorted object ID with its corresponding pack offset for constant-time lookup.
        for i, off in enumerate(struct.unpack(f">{count}I", data[table:table + 4 * count])):
            PACKS[data[1032 + i * size:1032 + (i + 1) * size].hex()] = (pack, off)
    return PACKS


# A packed object's compressed stream ends at zlib EOF; the pack format does not store its compressed byte length.
# Feed the decoder in chunks until it identifies the end of the compressed object.
def inflate(buf, pos):
    stream, out = zlib.decompressobj(), b""
    while not stream.eof and pos < len(buf):  # the pack records no compressed sizes, so feed until it ends
        out += stream.decompress(buf[pos:pos + 65536])
        pos += 65536
    # An unfinished stream means the pack ended before the object could be reconstructed.
    return out if stream.eof else die("truncated pack data")


# Decode a packed entry, resolving delta entries against their base before returning the full object.
# Packfiles can store complete objects or compact deltas that describe changes relative to another object.
@functools.lru_cache(maxsize=512)
def pack_object(pack, off):
    kind, pos = (pack[off] >> 4) & 7, off + 1
    # The object header stores its size as a variable-length integer; skip its remaining bytes first.
    while pack[pos - 1] & 128:
        pos += 1
    if kind not in (6, 7):
        # Non-delta entries store their object type directly in the pack header.
        return ("", "commit", "tree", "blob", "tag")[kind], inflate(pack, pos)
    if kind == 6:  # delta against an earlier object in this pack, addressed by distance
        # Offset deltas refer backwards from the current entry, not to an absolute pack position.
        back = pack[pos] & 127
        while pack[pos] & 128:
            pos += 1
            back = ((back + 1) << 7) | (pack[pos] & 127)
        base_kind, base = pack_object(pack, off - back)
        pos += 1
    else:  # delta against an object named by id
        # Reference deltas identify their base by object ID, so normal object lookup resolves it.
        size = algo()().digest_size
        base_kind, base = read_obj(pack[pos:pos + size].hex())
        pos += size
    # Both delta forms use the same instruction decoder once their base object is available.
    return base_kind, apply_delta(base, inflate(pack, pos))


# Git deltas describe a result as copies from the base plus literal insertions.
# Applying these instructions reconstructs the complete object expected by normal Git object readers.
def apply_delta(base, delta):
    pos, out = 0, bytearray()
    for _ in range(2):  # skip the base-size and result-size varints
        # These leading values describe the expected input and output sizes, not copy instructions.
        while delta[pos] & 128:
            pos += 1
        pos += 1
    while pos < len(delta):
        op, pos = delta[pos], pos + 1
        if op & 128:  # copy from base; the low bits say which offset/size bytes follow
            # Each set bit signals that the next byte contributes part of the copy offset or length.
            fields = [0] * 7
            for bit in range(7):
                if op & (1 << bit):
                    fields[bit], pos = delta[pos], pos + 1
            offset, size = (int.from_bytes(bytes(fields[:4]), "little"), int.from_bytes(bytes(fields[4:]), "little"))
            # Git interprets a zero copy length as 64 KiB, rather than an empty copy.
            out += base[offset:offset + (size or 0x10000)]
        else:  # insert literal bytes
            # Literal instructions carry their own bytes directly after the instruction length.
            out += delta[pos:pos + op]
            pos += op
    return bytes(out)


# Convert a raw commit object into the fields needed for history traversal and display.
# Parsing once and caching avoids repeatedly splitting the same commit during graph operations.
@functools.lru_cache(maxsize=None)
def parse_commit(sha):
    kind, data = read_obj(sha)
    if kind != "commit":
        raise ValueError(f"{sha[:7]} is a {kind}, not a commit")
    # Git separates commit headers from the message with one blank line.
    head, _, msg = data.decode(errors="replace").partition("\n\n")
    field = lambda key: re.findall(rf"^{key} (.*)$", head, re.M)  # header lines, one per match
    # Keep parent IDs as a list because merge commits can have more than one parent.
    return {"tree": field("tree")[0], "parent": field("parent"), "author": field("author")[0],
            "committer": field("committer")[0], "msg": msg.strip()}


# Tree entries contain mode, name and a raw object ID whose width depends on the repository hash format.
# The parser preserves file modes because executable files, symlinks and directories have different meanings.
def parse_tree(sha):
    data, pos, out, size = read_obj(sha)[1], 0, [], algo()().digest_size
    while pos < len(data):
        # Each entry stores its mode and name as text, followed by a NUL and a raw binary object ID.
        end = data.index(b"\0", pos)
        mode, name = data[pos:end].decode(errors="replace").split(" ", 1)
        out.append((mode, name, data[end + 1:end + 1 + size].hex()))
        pos = end + 1 + size
    return out


# Recursively enumerate files in a tree while retaining their repository-relative paths and modes.
# The optional skip set lets callers avoid revisiting objects shared by different commits or directories.
def walk(tree, prefix="", skip=None):
    # skip: optional set of ids already visited, so each object is yielded once across many commits.
    for mode, name, sha in parse_tree(tree):
        if skip is not None:
            if sha in skip:
                continue
            skip.add(sha)
        if mode == "40000":
            # Directory entries point to another tree, so descend while extending the relative path.
            yield from walk(sha, prefix + name + "/", skip)
        elif mode != "160000":  # 160000 is a submodule pointer, not a file
            # Submodule entries identify another repository and are not ordinary file blobs.
            yield prefix + name, mode, sha


# Rebuild Git tree objects from a flat path map, grouping nested paths into child trees.
# This lets the working directory snapshot be written back into Git's hierarchical tree format.
def write_tree(files):
    entries, subdirs = [], {}
    for p, (mode, data) in files.items():
        # Split each path at its first slash so nested files can be grouped under their parent directory.
        head, _, rest = p.partition("/")
        if rest:
            subdirs.setdefault(head, {})[rest] = (mode, data)
        else:
            # Files at the current level become blobs before their tree entries are assembled.
            entries.append((head, mode, write_obj("blob", data)))
    for name, sub in subdirs.items():
        # Child directories are written recursively and represented as tree objects in the parent.
        entries.append((name + "/", "40000", write_tree(sub)))
    # Git requires tree entries to be ordered using directory-aware name sorting.
    entries.sort()  # Git sorts a directory as if its name ended in "/"
    body = b"".join(os.fsencode(f"{m} {n.rstrip('/')}") + b"\0" + bytes.fromhex(s) for n, m, s in entries)
    return write_obj("tree", body)


# ---- references and history -----------------------------------------------

# Combine loose refs with packed-refs because Git may store references in either place.
# A reference is a name that points to an object ID, such as a branch or tag.
def refs():
    packed = Path(path("packed-refs"))
    lines = packed.read_text().splitlines() if packed.exists() else []
    # lines starting with "#" or "^" are comments and peeled-tag notes, not refs
    found = {name: sha for sha, name in (l.split(" ", 1) for l in lines if l[:1] not in "#^")}
    # Loose refs can coexist with packed refs; include them so recently updated branches are found.
    for p in glob.glob(path("refs", "**"), recursive=True):
        value = Path(p).read_text().strip() if os.path.isfile(p) else "ref:"
        if not value.startswith("ref:"):  # symbolic refs such as origin/HEAD point elsewhere
            found[p.replace(os.sep, "/")[len(G) + 1:]] = value
    return found


# Resolve the symbolic branch name or detached commit ID recorded in .git/HEAD.
# This distinction matters because HEAD can point to a branch name or directly to a commit.
def head_ref():
    # A branch HEAD reads "ref: refs/heads/main"; a detached HEAD holds a bare commit id.
    return Path(path("HEAD")).read_text().strip().removeprefix("ref: ")


# Turn HEAD into its current commit ID regardless of whether HEAD is attached or detached.
# Commands can use this helper without needing to understand the two HEAD representations.
def head_sha():
    ref = head_ref()
    return refs().get(ref) if ref.startswith("refs/") else ref


# Follow annotated tag objects until the referenced commit is reached.
# Lightweight tags already point directly to their target, while annotated tags wrap a tag object.
def peel(sha):
    kind, data = read_obj(sha)  # annotated tags wrap the commit they point to
    return peel(data.split()[1].decode()) if kind == "tag" else sha


# Walk parent links from every supplied ref tip; this includes commits not on the current branch.
# Tracking visited commits prevents duplicate work when branches share part of their history.
def reachable(tips):
    seen, stack = set(), [peel(t) for t in tips]
    while stack:
        sha = stack.pop()
        if sha not in seen:
            seen.add(sha)
            # A commit can have multiple parents, so include all of them when traversing the graph.
            stack += parse_commit(sha)["parent"]
    # Timestamp ordering gives callers a consistent oldest-first sequence for history-wide operations.
    return sorted(seen, key=lambda s: int(parse_commit(s)["committer"].split()[-2]))  # oldest first


# Resolve branch names, tags, abbreviated object IDs and simple first-parent ancestry expressions.
# This provides a small useful subset of Git revision syntax without implementing the full revision language.
def resolve(rev):
    base, _, back = rev.partition("~")
    # Short names such as "main" are accepted alongside their full refs/heads or refs/remotes paths.
    names = {r.split("/", 2)[-1]: s for r, s in refs().items()}  # "main", "v1.0" and "origin/main" all work
    names["HEAD"] = head_sha() or die("no commits yet")
    # Loose and packed objects are both included when resolving abbreviated IDs.
    ids = [Path(p).parent.name + Path(p).name for p in glob.glob(path("objects", "??", "*"))] + list(pack_index())
    matches = {i for i in ids if i.startswith(base)} if len(base) >= 4 else set()  # abbreviated ids need 4+ digits
    # Only accept an abbreviation when it identifies exactly one object; ambiguity must not choose arbitrarily.
    sha = peel(names.get(base) or (matches.pop() if len(matches) == 1 else die(f"bad revision '{rev}'")))
    # The "~N" suffix follows the first parent N times, matching the common Git ancestry shorthand.
    for _ in range(int(back or 0)):
        sha = (parse_commit(sha)["parent"] or die(f"'{rev}' goes past the first commit"))[0]
    return sha


# ---- snapshots ----------------------------------------------

# Materialise a commit tree as path-to-(mode, bytes), which makes comparisons straightforward.
# A flat mapping makes it possible to compare committed content with the working directory.
def commit_files(sha):
    return {p: (m, read_obj(s)[1]) for p, m, s in walk(parse_commit(sha)["tree"])}


# Snapshot the working directory without reading the repository's own .git metadata.
# File bytes and modes are retained so later tree creation and diff operations use the real content.
def working_files():
    out = {}
    for root, dirs, names in os.walk("."):
        # Excluding .git prevents repository objects and metadata from being committed as project files.
        dirs[:] = [d for d in dirs if d != G]
        for name in names:
            full = os.path.join(root, name)
            rel = os.path.relpath(full).replace(os.sep, "/")
            if os.path.islink(full):
                # Store a symlink's target as its content and preserve Git's symlink mode.
                out[rel] = ("120000", os.readlink(full).encode())
            else:
                # Executable permission is meaningful on Unix-like systems; Windows files use normal mode.
                mode = "100755" if os.name != "nt" and os.access(full, os.X_OK) else "100644"
                out[rel] = (mode, Path(full).read_bytes())
    return out


# Report only paths whose presence or contents differ between two snapshots.
# Returning a status with each path gives both the diff command and other callers a shared comparison result.
def changes(left, right):
    return [("A" if p not in left else "D" if p not in right else "M", p)
            for p in sorted(set(left) | set(right)) if left.get(p) != right.get(p)]


# ---- secret scanning -------------------------------------------------------

# Keep known credential formats separate from the generic assignment heuristic.
# Specific patterns are more reliable; the generic rule is reserved for suspicious values assigned to key-like names.
RULES = [
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("GitHub token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}")),
]
KEYWORDS = r"(?:password|passwd|secret|api[_-]?key|token)\w*\s*[:=]\s*['\"]?"
GENERIC = re.compile(KEYWORDS + r"([A-Za-z0-9+/=_-]{16,})", re.I)
# The lower-case pass avoids case-insensitive matching overhead; it is paired with the original text for exact patterns.
FAST = re.compile(KEYWORDS + r"[a-z0-9+/=_-]{16,}")  # same rule for lower-cased text: much faster than re.I
# Combine specific pattern starts so candidate lines can be located before running every full check.
RULE_START = re.compile("|".join(rx.pattern for _, rx in RULES))


# Estimate character unpredictability to distinguish random-looking credentials from ordinary words.
# Shannon entropy is a heuristic, not proof that a value is a secret; it helps filter generic matches.
def entropy(s):
    return -sum(n / len(s) * math.log2(n / len(s)) for n in map(s.count, set(s)))


# Inspect text files for known credential formats and likely high-entropy assigned values.
# The scanner deliberately works line by line so findings can point to a useful location in the file.
def scan(data):
    # Binary content is skipped because arbitrary bytes are not useful input for this text-oriented secret check.
    text = data.decode(errors="replace") if b"\0" not in data[:8000] else ""  # binaries are skipped
    low, lines = text.lower(), text.split("\n")
    # Cheap whole-file passes find candidate lines; the exact checks below run on those lines only.
    found = {s.count("\n", 0, m.start()) + 1 for s, rx in ((low, FAST), (text, RULE_START)) for m in rx.finditer(s)}
    for number in sorted(found):
        # This marker allows a repository author to suppress a known false positive on a specific line.
        if "tinygit:ignore" in lines[number - 1]:  # lets a team mark a known false positive
            continue
        # Run the specific credential checks only on candidate lines to reduce unnecessary scanning.
        hits = [(label, m.group()) for label, rx in RULES for m in rx.finditer(lines[number - 1])]
        # Generic matches need stronger evidence because ordinary configuration values can look token-like.
        m = GENERIC.search(lines[number - 1])
        if m and entropy(m[1]) >= 3.5 and re.search(r"\d", m[1]) and all(m[1] not in v for _, v in hits):
            hits.append(("high-entropy secret", m[1]))  # long, random-looking values only
        for label, value in hits:
            # Return the line number and matched value so callers can report or mask the finding as appropriate.
            yield number, label, value


# Scan each distinct tree reachable from refs; shared trees are skipped to avoid repeated blob work.
# Starting from every reference catches leaks in branches and tags, not only the currently checked-out branch.
def audit():
    findings, seen = [], set()
    for sha in reachable(refs().values()):  # every branch, tag and remote, oldest commit first
        tree = parse_commit(sha)["tree"]
        if tree in seen:
            continue
        # A tree ID represents its complete directory snapshot, so revisiting it cannot reveal new file content.
        seen.add(tree)
        for p, _, blob in walk(tree, "", seen):
            data = read_obj(blob)[1]
            # Keep the commit ID with each result so an auditor can locate the historical revision containing it.
            findings += [(sha, p, n, label, v) for n, label, v in scan(data)]
    return findings


# ---- commands --------------------------------------------------------------

# Create the minimum Git directory structure needed for a new repository.
# The initial HEAD points to main but does not create a commit until the first successful commit command.
def cmd_init(args):
    if os.path.exists(G):
        die("repository already exists")
    os.makedirs(path("objects"))
    os.makedirs(path("refs", "heads"))
    Path(path("HEAD")).write_bytes(b"ref: refs/heads/main\n")
    if "--sha256" in args:  # the hash function Git 3.0 is planned to make the default
        # Record the hash extension in Git's config so subsequent object operations use SHA-256.
        Path(path("config")).write_bytes(b"[core]\nrepositoryformatversion = 1\n[extensions]\nobjectformat = sha256\n")
    print(f"initialized empty repository in {os.path.abspath(G)}")


# Snapshot the whole working tree and write a real Git commit object on the current branch.
# Secret scanning happens before any new commit is written, so the default behaviour blocks likely leaks.
def cmd_commit(args):
    words, ref, files = [a for a in args if a not in ("-m", "--force")], head_ref(), working_files()
    if not words or not words[-1].strip():
        die("usage: tinygit commit [--force] -m MESSAGE")
    if not ref.startswith("refs/"):
        die("HEAD is detached; switch to a branch with real git first")
    # Scan the snapshot before writing objects; --force is an explicit override for a reviewed finding.
    leaks = [f"{p}:{n} {label}" for p, (_, data) in files.items() for n, label, _ in scan(data)]
    if leaks and "--force" not in args:  # stop the leak before it enters history
        die(f"refusing to commit, possible secret at {leaks[0]} ({len(leaks)} found); use --force to override")
    tree, parent = write_tree(files), head_sha()
    # Identical trees do not need another commit unless the snapshot has actually changed.
    if parent and parse_commit(parent)["tree"] == tree:
        die("nothing to commit, working tree clean")
    # Respect Git's author environment variables so commits can be attributed consistently with Git.
    name, email = os.environ.get("GIT_AUTHOR_NAME", "tinygit"), os.environ.get("GIT_AUTHOR_EMAIL", "tinygit@localhost")
    who = f"{name} <{email}> " + os.environ.get("GIT_AUTHOR_DATE", f"{int(time.time())} +0000")
    parents = [f"parent {parent}"] if parent else []
    # The commit object records its tree, parent, author, committer and message in Git's expected format.
    lines = [f"tree {tree}", *parents, f"author {who}", f"committer {who}", "", words[-1]]
    sha = write_obj("commit", ("\n".join(lines) + "\n").encode())
    # Updating the branch ref makes the new commit the branch tip without rewriting earlier objects.
    Path(path(*ref.split("/"))).write_bytes(f"{sha}\n".encode())
    print(f"[{ref.split('/')[-1]} {sha[:7]}] {words[-1].splitlines()[0]}")


# Display reachable commits newest first, while reachable() provides a timestamp-sorted history.
# The command formats the stored commit metadata into a compact, readable log.
def cmd_log(args):
    for sha in reachable([head_sha() or die("no commits yet")])[::-1][:int(args[0]) if args else None]:
        c = parse_commit(sha)
        # Convert the stored Unix timestamp to UTC so the displayed date is independent of local timezone.
        stamp = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(int(c["author"].split()[-2])))
        # Merge commits display their parent IDs because they have more than one line of ancestry.
        merge = "Merge:  " + " ".join(p[:7] for p in c["parent"]) + "\n" if len(c["parent"]) > 1 else ""
        print(f"commit {sha}\n{merge}Author: {c['author'].rsplit(' ', 2)[0]}\nDate:   {stamp}")
        print("\n    " + c["msg"].replace("\n", "\n    ") + "\n")


# Compare a selected commit with another commit or with the current working tree.
# Text files receive unified diffs; binary files are identified without attempting text decoding.
def cmd_diff(args):
    left = commit_files(resolve(args[0] if args else "HEAD"))
    right = commit_files(resolve(args[1])) if len(args) > 1 else working_files()
    for status, p in changes(left, right):
        print(f"{status} {p}")
        old, new = left.get(p, (0, b""))[1], right.get(p, (0, b""))[1]
        if b"\0" in old + new:
            # Binary content cannot be represented meaningfully as a line-based text diff.
            print("  (binary file differs)")
            continue
        a, b = old.decode(errors="replace").splitlines(), new.decode(errors="replace").splitlines()
        # difflib supplies the familiar unified format with old and new file labels.
        for line in difflib.unified_diff(a, b, f"a/{p}", f"b/{p}", lineterm=""):
            print(line)


# Print masked findings and return a failing status when history contains possible secrets.
# Masking avoids printing the full credential while still showing enough characters to help identify it.
def cmd_audit(args):
    findings = audit()
    for sha, p, number, label, value in findings:
        print(f"{sha[:7]}  {p}:{number}  {label}  {value[:4]}{'*' * 8}")
    print(f"{len(findings)} possible secret(s) found in history")
    return 1 if findings else 0  # a non-zero exit lets CI fail the build


# Publish the repository using Git's dumb HTTP layout so an ordinary git clone can fetch it.
# The command refuses to expose a history containing possible secrets unless the user explicitly overrides it.
def cmd_serve(args):
    if audit() and "--force" not in args:
        die("refusing to serve: history has possible secrets (run 'audit', or pass '--force')")
    # Dumb HTTP clients need reference and pack-list metadata in addition to the object files themselves.
    public = {r: s for r, s in refs().items() if r.startswith(("refs/heads/", "refs/tags/"))}
    Path(path("info")).mkdir(exist_ok=True)
    Path(path("info", "refs")).write_bytes("".join(f"{sha}\t{ref}\n" for ref, sha in public.items()).encode())
    Path(path("objects", "info")).mkdir(exist_ok=True)  # "dumb" HTTP clients also need the pack list
    packs = glob.glob(path("objects", "pack", "*.pack"))
    Path(path("objects", "info", "packs")).write_bytes(("".join(f"P {Path(p).name}\n" for p in packs) + "\n").encode())
    # Bind to loopback only: this local server is intended for testing and local clone demonstrations.
    port = int(next((a for a in args if a.isdigit()), 8000))
    handler = lambda *a, **k: http.server.SimpleHTTPRequestHandler(*a, directory=G, **k)
    print(f"serving on http://127.0.0.1:{port}   try: git clone http://127.0.0.1:{port} copy")
    http.server.ThreadingHTTPServer(("127.0.0.1", port), handler).serve_forever()


# Keep command dispatch explicit: each public command has one dedicated handler.
# This makes the supported command surface easy to inspect and avoids hidden command behaviour.
COMMANDS = {"init": cmd_init, "commit": cmd_commit, "log": cmd_log, "diff": cmd_diff,
            "audit": cmd_audit, "serve": cmd_serve}


# Validate the command and repository context, then convert expected input and storage errors into clean CLI messages.
# Catching expected operational errors here keeps individual commands focused on their Git-specific work.
def main(argv):
    if not argv or argv[0] not in COMMANDS:
        die("usage: tinygit {" + ",".join(COMMANDS) + "} [args]")
    if argv[0] != "init" and not os.path.isdir(G):
        die("not a repository (run 'tinygit init')")
    try:
        # Dispatch only after validating the command and repository state.
        return COMMANDS[argv[0]](argv[1:]) or 0
    except (KeyboardInterrupt, BrokenPipeError):
        # Treat user interruption and a closed output pipe as normal termination.
        return 0
    except (OSError, zlib.error, ValueError, KeyError, IndexError, struct.error) as err:
        # Convert common filesystem, decompression and malformed-object errors into one CLI error format.
        die(f"{argv[0]} failed: {err}")


# Run the CLI only when this file is executed, not when its functions are imported by tests.
if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

"""Receive only signed release data. Run from a checkout of the distribution repo's main."""

import base64
import hashlib
import html
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

REPO = "yhzion/sogon-releases"
WORKFLOW = ".github/workflows/receive-release.yml"
CHANNELS = ("stable", "preview", "edge")
TAG = re.compile(
    r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})(?:-(preview|edge)\.([1-9][0-9]{0,8}))?"
)
S = "{http://www.andymatuschak.org/xml-namespaces/sparkle}"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def out(*args):
    return subprocess.check_output(args, text=True).strip()


def git(*args):
    return out("git", *args)


def version(tag):
    m = TAG.fullmatch(tag)
    require(m, "Invalid tag")
    tier = m[4] or "stable"
    return (*map(int, m.group(1, 2, 3)), -CHANNELS.index(tier), int(m[5] or 0))


def safe_json(data):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "Duplicate JSON field")
        return obj

    return json.loads(data.decode("utf-8"), object_pairs_hook=unique)


def appcast(data):
    # Only an RSS item. Disallow DTDs, stylesheet PIs and non-UTF8 documents.
    text = data.decode("utf-8")
    require(
        "<!" not in text and "<?" not in re.sub(r"^<\?xml [^?]+\?>", "", text),
        "Unexpected XML declaration",
    )
    root = ET.fromstring(text)
    require(root.tag == "rss" and root.attrib == {"version": "2.0"}, "Invalid RSS root")
    (channel,) = root
    title, item = channel
    require(
        (channel.tag, title.tag, item.tag) == ("channel", "title", "item"),
        "Invalid RSS channel",
    )
    fields = [
        "title",
        S + "version",
        S + "shortVersionString",
        S + "minimumSystemVersion",
        "description",
        "enclosure",
    ]
    require([e.tag for e in item] == fields, "Unexpected appcast fields")
    require(
        not (channel.attrib or title.attrib or len(title) or item.attrib)
        and all(not len(e) and not e.attrib for e in list(item)[:-1]),
        "Unexpected RSS attributes or elements",
    )
    enclosure = item[-1]
    require(
        not len(enclosure)
        and set(enclosure.attrib) == {"type", "url", "length", S + "edSignature"},
        "Invalid enclosure",
    )
    return item


def prior(channel):
    prefix = Path("feeds") / channel
    record = safe_json(prefix.with_suffix(".json").read_bytes())
    item = appcast(prefix.with_suffix(".xml").read_bytes())
    tag, build = record["tag"], record["build"]
    v = version(tag)
    require(
        -v[3] <= CHANNELS.index(channel) and type(build) is int and build > 0,
        "Invalid prior channel",
    )
    require(
        (tag, str(build), tag[1:]) == tuple(e.text for e in list(item)[:3]),
        "Prior JSON/XML disagree",
    )
    return v, build


def signer_config():
    cert = os.environ["SOGON_ANDROID_CERT_SHA256"].replace(":", "").lower()
    key = base64.b64decode(os.environ["SPARKLE_PUBLIC_ED_KEY"], validate=True)
    require(
        re.fullmatch("[0-9a-f]{64}", cert) and len(key) == 32,
        "Missing or invalid signer pins",
    )
    tools = Path(os.environ["ANDROID_HOME"], "build-tools", "35.0.0")
    for binary in (
        tools / "apksigner",
        tools / "aapt2",
        shutil.which("openssl"),
        shutil.which("gh"),
    ):
        require(
            binary and os.access(binary, os.X_OK), "Release verification tool missing"
        )
    return cert, key, tools


def read_handoff(ref, sha, dest, names, binaries):
    git("fetch", "--no-tags", "--depth=1", "origin", ref)
    require(git("rev-parse", "FETCH_HEAD") == sha, "Handoff moved")
    # rev-list would hide parents at a shallow boundary. Inspect the actual commit headers.
    headers = git("cat-file", "commit", sha).split("\n\n", 1)[0].splitlines()
    require(
        not any(h.startswith("parent ") for h in headers),
        "Handoff must be a root commit",
    )
    expected = {"payload/" + n for n in names} | {WORKFLOW}
    entries = {}
    for line in git("ls-tree", "-rl", sha).splitlines():
        meta, path = line.split("\t", 1)
        mode, kind, oid, size = meta.split()
        require(
            path in expected and mode == "100644" and kind == "blob",
            "Unexpected path or mode",
        )
        limit = (
            100 * 1024**2 if path in {"payload/" + n for n in binaries} else 64 * 1024
        )
        require(0 < int(size) <= limit, "Handoff file size out of bounds")
        entries[path] = oid
    require(set(entries) == expected, "Incomplete handoff")
    require(
        entries[WORKFLOW] == git("rev-parse", "HEAD:" + WORKFLOW),
        "Handoff workflow differs from main",
    )
    for name in names:
        with (dest / name).open("xb") as sink:
            subprocess.run(
                ["git", "cat-file", "blob", entries["payload/" + name]],
                stdout=sink,
                check=True,
            )


def verify_binaries(apk, archive, signature, tag, build, config):
    cert, key, tools = config
    report = out(tools / "apksigner", "verify", "--print-certs", apk)
    require(
        re.findall(
            r"^Signer #\d+ certificate SHA-256 digest: ([a-f0-9]+)$", report, re.M
        )
        == [cert],
        "APK signer mismatch",
    )
    (package,) = (
        s
        for s in out(tools / "aapt2", "dump", "badging", apk).splitlines()
        if s.startswith("package:")
    )
    fields = dict(re.findall(r"(\w+)='([^']*)'", package))
    require(
        [fields.get(k) for k in ("name", "versionName", "versionCode")]
        == ["com.sogon.android", tag[1:], str(build)],
        "APK identity/version mismatch",
    )
    # RFC 8410 Ed25519 SubjectPublicKeyInfo prefix; openssl verifies the exact ZIP bytes.
    pub, sig = archive.parent / "verify.der", archive.parent / "verify.sig"
    pub.write_bytes(bytes.fromhex("302a300506032b6570032100") + key)
    sig.write_bytes(base64.b64decode(signature, validate=True))
    subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-verify",
            "-pubin",
            "-keyform",
            "DER",
            "-inkey",
            pub,
            "-rawin",
            "-in",
            archive,
            "-sigfile",
            sig,
        ],
        check=True,
    )
    with zipfile.ZipFile(archive) as z:
        (info,) = (
            i for i in z.infolist() if i.filename == "Sogon.app/Contents/Info.plist"
        )
        require(info.file_size <= 64 * 1024, "Oversized app metadata")
        plist = plistlib.loads(z.read(info))
    require(
        [
            plist.get(k)
            for k in (
                "CFBundleIdentifier",
                "SogonVersionName",
                "CFBundleShortVersionString",
                "CFBundleVersion",
                "SUPublicEDKey",
            )
        ]
        == [
            "com.sogon.macos",
            tag[1:],
            tag[1:].split("-")[0],
            str(build),
            base64.b64encode(key).decode(),
        ],
        "App identity/version mismatch",
    )


def admit(dest, tag, ref, sha, config):
    apk = f"sogon-{tag}-arm64-v8a.apk"
    archive = f"sogon-{tag}-macos-arm64.zip"
    assets = [apk, archive, apk + ".sha256", archive + ".sha256"]
    names = assets + ["feed.json", "feed.xml", "notes.txt"]
    read_handoff(ref, sha, dest, names + ["manifest.json"], (apk, archive))
    hashes = {}
    for name in names:
        with (dest / name).open("rb") as f:
            hashes[name] = hashlib.file_digest(f, "sha256").hexdigest()
    manifest = safe_json((dest / "manifest.json").read_bytes())
    build = manifest["build"]
    require(
        type(build) is int
        and 1 < build <= 2100000000
        and type(manifest["schema"]) is int
        and manifest == dict(schema=1, tag=tag, build=build, files=hashes),
        "Manifest mismatch",
    )
    notes = (dest / "notes.txt").read_bytes().decode("utf-8")
    for name in (apk, archive):
        require(
            (dest / (name + ".sha256")).read_bytes()
            == f"{hashes[name]}  {name}\n".encode(),
            "Checksum sidecar mismatch",
        )
    record = safe_json((dest / "feed.json").read_bytes())
    require(
        type(record["build"]) is int
        and record
        == dict(
            tag=tag,
            build=build,
            notes=notes,
            android=dict(file=apk, sha256=hashes[apk]),
            macos=dict(file=archive, sha256=hashes[archive]),
        ),
        "Feed JSON mismatch",
    )
    item = appcast((dest / "feed.xml").read_bytes())
    require(
        [e.text for e in list(item)[:5]]
        == [tag, str(build), tag[1:], "26.0", "<pre>" + html.escape(notes) + "</pre>"],
        "Appcast version or notes mismatch",
    )
    enc = item[-1].attrib
    require(
        enc["url"] == f"https://github.com/{REPO}/releases/download/{tag}/{archive}"
        and enc["length"] == str((dest / archive).stat().st_size)
        and enc["type"] == "application/octet-stream",
        "Appcast enclosure mismatch",
    )
    verify_binaries(
        dest / apk, dest / archive, enc[S + "edSignature"], tag, build, config
    )
    return build, notes, {name: hashes[name] for name in assets}


def api(path, method="GET", body=None):
    cmd = ["gh", "api", "--method", method, f"repos/{REPO}/{path}"]
    if body is not None:
        cmd += ["--input", "-"]
    return json.loads(
        subprocess.check_output(
            cmd, input=json.dumps(body) if body is not None else None, text=True
        )
    )


def release(dest, tag, head, notes, assets, stable):
    remote_tag = "refs/tags/" + tag
    require(
        not git("ls-remote", "--refs", "origin", remote_tag),
        "Public tag already exists",
    )
    # Include unpublished drafts too. No destructive retries or adoption by tag name.
    tags = out(
        "gh",
        "api",
        "--paginate",
        f"repos/{REPO}/releases?per_page=100",
        "--jq",
        ".[].tag_name",
    ).splitlines()
    require(tag not in tags, "Public release or draft already exists")
    draft = api(
        "releases",
        "POST",
        dict(
            tag_name=tag,
            target_commitish=head,
            name=tag,
            body=notes,
            draft=True,
            prerelease=not stable,
        ),
    )
    rid = draft["id"]
    for name, digest in assets.items():
        asset = json.loads(
            out(
                "gh",
                "api",
                "--method",
                "POST",
                "-H",
                "Content-Type: application/octet-stream",
                "--input",
                dest / name,
                f"https://uploads.github.com/repos/{REPO}/releases/{rid}/assets?name={name}",
            )
        )
        require(
            asset["name"] == name and asset["digest"] == "sha256:" + digest,
            "Uploaded asset mismatch",
        )

    def verify_assets(r):
        require(
            len(r["assets"]) == len(assets)
            and {
                a["name"]: a["digest"] for a in r["assets"] if a["state"] == "uploaded"
            }
            == {n: "sha256:" + h for n, h in assets.items()},
            "Release asset inventory mismatch",
        )

    ready = api(f"releases/{rid}")
    require(
        ready["draft"]
        and ready["tag_name"] == tag
        and ready["target_commitish"] == head,
        "Draft changed",
    )
    verify_assets(ready)
    # Create-only lightweight tag. Never let release creation implicitly tag handoff/HEAD.
    api("git/refs", "POST", dict(ref=remote_tag, sha=head))
    live = api(
        f"releases/{rid}",
        "PATCH",
        dict(draft=False, make_latest="true" if stable else "false"),
    )
    require(
        not live["draft"]
        and live["tag_name"] == tag
        and api("git/ref/tags/" + tag)["object"]["sha"] == head,
        "Public release/tag mismatch",
    )
    verify_assets(live)


def receive(dest, config):
    ref, sha = os.environ["GITHUB_REF"], os.environ["GITHUB_SHA"]
    prefix = "refs/heads/handoff/"
    tag = ref.removeprefix(prefix)
    require(
        ref == prefix + tag and re.fullmatch("[a-f0-9]{40}", sha), "Invalid push ref"
    )
    v = version(tag)
    head = git("rev-parse", "HEAD")
    build, notes, assets = admit(dest, tag, ref, sha, config)
    paths = []
    for channel in CHANNELS[-v[3] :]:
        old, number = prior(channel)
        require(
            v > old and build > number, f"Refusing downgrade or duplicate in {channel}"
        )
        for ext in ("json", "xml"):
            path = Path(f"feeds/{channel}.{ext}")
            require(
                path.is_file()
                and not path.is_symlink()
                and not path.parent.is_symlink(),
                "Invalid main feed path",
            )
            shutil.copyfile(dest / f"feed.{ext}", path)
            paths.append(str(path))
    git(
        "-c",
        "user.name=Release Receiver",
        "-c",
        "user.email=release@users.noreply.github.com",
        "commit",
        "-m",
        f"Update feeds for {tag}",
        "--only",
        "--",
        *paths,
    )
    require(
        git("ls-remote", "--refs", "origin", "refs/heads/main").split()[0] == head,
        "Main moved during verification",
    )
    release(dest, tag, head, notes, assets, stable=v[3] == 0)
    # No broken feeds on upload failure. A release and a Git transaction cannot be one
    # transaction: if this push fails, keep the verified release and handoff for recovery.
    git(
        "push",
        "--no-follow-tags",
        "--force-with-lease=refs/heads/main:" + head,
        "origin",
        "HEAD:refs/heads/main",
    )
    # A cleanup failure must not undo a successfully advertised release. Delete only
    # the exact verified handoff commit, never a replacement branch.
    git(
        "push",
        "--no-follow-tags",
        "--force-with-lease=" + ref + ":" + sha,
        "origin",
        ":" + ref,
    )
    print(f"Published {tag}, advanced feeds and removed its handoff.")


if __name__ == "__main__":
    config = signer_config()
    if sys.argv[1:] == ["--check"]:
        for channel in CHANNELS:
            prior(channel)
        print(
            "Verified receiver toolchain, signer pin formats and all current feed version pairs. No mutations."
        )
    elif sys.argv[1:] == ["--receive"]:
        with tempfile.TemporaryDirectory() as work:
            receive(Path(work), config)
    else:
        sys.exit("Use --check or --receive")

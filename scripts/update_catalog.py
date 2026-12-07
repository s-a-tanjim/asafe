"""Refresh review commands from pinned tldr-pages and Microsoft Learn indexes, offline.

Pass the tldr source archive and the GitHub recursive tree JSON for Windows PowerShell.
tldr entries require a matching English example. Cmdlets require a module reference page.
"""

import argparse
from collections import defaultdict
import json
from pathlib import Path, PurePosixPath
import re
import tarfile

REVISION = "2f4c2a112be1143038083a0dcfeb5868e7c93c69"
WINDOWS_TREE = "17e4dc3c48450c1e7100a3983a5e047a986cc60d"
WINDOWS_MODULES = set("""
ActiveDirectory Appx BitLocker Defender DhcpServer Dism DnsClient DnsServer GroupPolicy
Hyper-V International NetAdapter NetSecurity NetTCPIP PrintManagement ScheduledTasks
SmbShare Storage UpdateServices VpnClient WebAdministration WindowsServerBackup
""".split())
ROOT = Path(__file__).resolve().parents[1] / "rules"
SCOPES = ("shared", "bash", "powershell", "cmd")
# Platform packs hold authored rules only. Their commands still count as known.
PLATFORM_PACKS = ("linux", "macos", "windows")
PLATFORMS = {"common", "linux", "osx", "windows"}
TITLE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+:-]*(?: [A-Za-z0-9][A-Za-z0-9_.+:-]*)*")
CMD = set("assoc break call cd chdir cls color copy date del dir echo endlocal erase exit for ftype goto if md mkdir mklink move path pause popd prompt pushd rd rem ren rename rmdir set setlocal shift start time title type ver verify vol".split())
BASH = set("alias bg bind break builtin caller cd command compgen complete compopt continue declare dirs disown echo enable eval exec exit export false fc fg getopts hash help history jobs kill let local logout mapfile popd printf pushd pwd read readarray readonly return set shift shopt source suspend test times trap true type typeset ulimit umask unalias unset wait".split())
# Interpreter wrappers have their own source checks. Their launch modes aren't subcommands.
INTERPRETERS = {"bash", "dash", "sh", "zsh", "cmd", "cmd.exe", "powershell", "pwsh", "sudo"}

FAMILIES = {
    "Review repository access, hooks and local changes.": "git gh glab hg jj svn fossil gitlab",
    "Review the container, cluster and daemon access this operation requires.": "docker podman kubectl helm minikube k3d kind ctr nerdctl buildah",
    "Review the target account, credentials and remote resources.": "aws az gcloud doctl b2 gsutil terraform pulumi openstack linode-cli",
    "Review package sources, installation hooks and filesystem changes.": "apt apt-get apt-cache apt-mark dpkg dnf yum zypper rpm apk pacman paru yay brew port choco scoop winget snap flatpak pip pip3 pipx npm npx pnpm yarn cargo gem composer uv conda mamba nix nix-env",
    "Review build configuration and project code that may run.": "make cmake ninja meson gradle mvn bazel go dotnet mix deno bun",
    "Review the connection, transfer direction and destination.": "ssh scp sftp curl wget wget2 rsync rclone ftp lftp aria2c http",
    "Review service, device and system configuration changes.": "systemctl service launchctl networksetup sc net netsh dism reg diskpart diskutil nmcli ip firewall-cmd ufw",
}
REASON = {cmd: reason for reason, names in FAMILIES.items() for cmd in names.split()}
GENERIC = "Review this command's arguments and side effects."
# Reference descriptions help choose an explanation only. Their wording never
# controls an allow or deny decision.
PURPOSES = [
    (r"password|credential|secret|keyring|token|encrypt|decrypt|signatures?", "Review the keys, credentials and data involved."),
    (r"network|download|upload|server|protocol|remote|web requests?|socket", "Review network access and the destination."),
    (r"packages?|install|dependencies|repository manager", "Review package sources, installation hooks and filesystem changes."),
    (r"delet|eras(e|ing)|destroy|wipe|remove files", "Review the data selected for removal."),
    (r"compress|decompress|archiv|extract", "Review archive contents and the input and output paths."),
    (r"compil|build|interpreter|execut(e|ion)|run scripts", "Review the code, plugins and configuration that may run."),
    (r"convert|render|process images|transcod|audio|video|pdf|bitmap", "Review the input files, output paths and format handlers."),
    (r"configur|devices?|hardware|kernel|manage|system service", "Review the target and any system configuration changes."),
    (r"copy|create|modify|edit|rename|replace|synchroniz|write", "Review the input paths and the files this operation may change."),
    (r"display|show|list|print|report|search|inspect|monitor|information|find ", "Review the data sources, operands and output options."),
]


def read_pages(archive):
    pages = defaultdict(set)
    descriptions = defaultdict(list)
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            path = PurePosixPath(member.name)
            if not (member.isfile() and len(path.parts) == 4
                    and path.parts[:2] == (f"tldr-{REVISION}", "pages")
                    and path.parts[2] in PLATFORMS and path.suffix == ".md"):
                continue
            lines = tar.extractfile(member).read().decode().splitlines()
            if not lines or not lines[0].startswith("# "):
                continue
            title = lines[0][2:].strip()
            if not TITLE.fullmatch(title) or title.split()[0].lower() in INTERPRETERS:
                continue
            # tldr sometimes spells a subcommand as {{[i|install]}}.
            # Only expand such a token when the literal title supplies the word.
            for line in lines:
                if not (line.startswith("`") and line.endswith("`")):
                    continue
                words = line[1:-1].split()
                title_words = title.split()
                if len(words) < len(title_words):
                    continue
                for actual, word in zip(words, title_words):
                    alternatives = re.fullmatch(r"\{\{\[([A-Za-z0-9_|-]+)\]\}\}", actual)
                    choices = alternatives[1].split("|") if alternatives else [actual]
                    if word not in choices:
                        break
                else:
                    pages[title].add(path.parts[2])
                    descriptions[title].append(next((s[2:] for s in lines if s.startswith("> ")), ""))
                    break
    return pages, descriptions


def scopes(title, platforms):
    cmd = title.split()[0]
    if re.fullmatch(r"[A-Z][a-z]+-[A-Z][A-Za-z0-9]+", cmd):
        return ["powershell"]
    builtins = []
    if cmd in CMD and "windows" in platforms:
        builtins.append("cmd")
    if cmd in BASH and platforms - {"windows"}:
        builtins.append("bash")
    return builtins or ["shared"]


def read_cmdlets(path):
    tree = json.loads(path.read_text())
    if tree["sha"] != WINDOWS_TREE or tree["truncated"]:
        raise ValueError("expected the complete pinned Windows PowerShell documentation tree")
    for entry in tree["tree"]:
        page = PurePosixPath(entry["path"])
        if (entry["type"] == "blob" and len(page.parts) == 4
                and page.parts[:2] == ("docset", "winserver2025-ps")
                and page.parent.name in WINDOWS_MODULES and page.suffix == ".md"
                and page.stem != page.parent.name
                and re.fullmatch(r"[A-Z][a-z]+-[A-Za-z][A-Za-z0-9]+", page.stem)):
            yield page.stem, page.parent.name


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("windows_tree", type=Path)
    args = parser.parse_args()
    pages, descriptions = read_pages(args.archive)
    packs = {scope: json.loads((ROOT / f"{scope}.json").read_text()) for scope in SCOPES}
    known = {scope: {tuple(rule["cmd"]) for rule in pack["rules"]} for scope, pack in packs.items()}
    for name in PLATFORM_PACKS:
        for rule in json.loads((ROOT / f"{name}.json").read_text())["rules"]:
            known[rule.get("shell", "shared")].add(tuple(rule["cmd"]))
    catalog = {scope: defaultdict(list) for scope in SCOPES}
    for title, platforms in sorted(pages.items()):
        prefix = tuple(title.split())
        for scope in scopes(title, platforms):
            if prefix in known["shared"] or prefix in known[scope]:
                continue
            reason = REASON.get(prefix[0])
            if reason is None:
                summary = " ".join(descriptions[title]).lower()
                reason = next((reason for pattern, reason in PURPOSES if re.search(pattern, summary)), GENERIC)
            catalog[scope][reason].append(title)
    existing = {name.casefold() for names in catalog["powershell"].values() for name in names}
    existing.update(rule["cmd"][0].casefold() for rule in packs["powershell"]["rules"])
    for cmdlet, module in sorted(read_cmdlets(args.windows_tree)):
        if cmdlet.casefold() not in existing:
            verb = cmdlet.partition("-")[0]
            if verb in {"Get", "Find", "Test", "Measure", "Compare"}:
                reason = f"Review the {module} target and the system information returned."
            else:
                reason = f"Review the {module} target and the changes this cmdlet may make."
            catalog["powershell"][reason].append(cmdlet)
            existing.add(cmdlet.casefold())
    distinct = {name.casefold() for groups in catalog.values() for names in groups.values() for name in names}
    standalone = sum(" " not in name for name in distinct)
    if standalone < 5000:
        parser.error(f"expected 5,000 distinct standalone commands, found {standalone}")
    for scope, pack in packs.items():
        pack["review_commands"] = dict(sorted(catalog[scope].items()))
        (ROOT / f"{scope}.json").write_text(json.dumps(pack, indent=2, ensure_ascii=False) + "\n")
    print(f"{len(distinct)} distinct additional documented commands and subcommands ({standalone} standalone)")


if __name__ == "__main__":
    main()

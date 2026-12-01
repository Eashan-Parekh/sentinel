"""Transparent, rule-based priority. No scores and no malware judgement.

The priority of an event is the higher of two things:

* the importance the user gave the folder, and
* the level suggested by the type of file involved.

Every result carries a sentence saying which rules applied.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath

from .models import Category, EntryKind, EventType, Level

EXECUTABLE_EXTENSIONS = frozenset(
    ".app .bin .dll .dmg .dylib .exe .jar .kext .mpkg .msi .o .pkg .so".split()
)
SCRIPT_EXTENSIONS = frozenset(
    ".applescript .bash .bat .cmd .command .csh .fish .js .lua .mjs .php .pl .ps1 "
    ".py .rb .scpt .sh .tcl .ts .vbs .workflow .zsh".split()
)
CONFIG_EXTENSIONS = frozenset(
    ".cer .cfg .conf .config .crt .entitlements .env .ini .json .key .mobileconfig "
    ".pem .plist .properties .toml .xml .yaml .yml".split()
)
DOCUMENT_EXTENSIONS = frozenset(
    ".csv .doc .docx .gif .heic .jpeg .jpg .key .md .mov .mp3 .mp4 .numbers .odt "
    ".pages .pdf .png .ppt .pptx .rtf .tif .tiff .txt .xls .xlsx".split()
) - {".key"}
# Files whose names alone mean they control logins, shells or automatic startup.
IMPORTANT_CONFIG_NAMES = frozenset(
    {
        ".bash_profile", ".bashrc", ".env", ".gitconfig", ".netrc", ".npmrc",
        ".profile", ".zprofile", ".zshenv", ".zshrc", ".zlogin",
        "authorized_keys", "crontab", "hosts", "known_hosts", "passwd",
        "shadow", "ssh_config", "sshd_config", "sudoers",
    }
)  # fmt: skip
IMPORTANT_CONFIG_DIRS = frozenset({".ssh", "LaunchAgents", "LaunchDaemons"})
# Configuration formats that commonly decide what runs or who is trusted.
IMPORTANT_CONFIG_EXTENSIONS = frozenset(
    ".entitlements .env .mobileconfig .pem .key".split()
)
SSH_PRIVATE_KEY_NAMES = frozenset({"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"})
# Mach-O (thin and universal), ELF and Windows executables.
BINARY_MAGIC = (
    b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
    b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbe", b"\x7fELF", b"MZ",
)  # fmt: skip

ASSESS_CHANGE = "Integrity change detected"
ASSESS_NOTEWORTHY = "Potentially noteworthy change"
ASSESS_INCOMPLETE = "Integrity check incomplete"


@dataclass(frozen=True)
class FileTraits:
    category: Category
    important: bool = False  # important configuration file
    why: str = ""  # how the category was determined


@dataclass(frozen=True)
class Assessment:
    priority: Level
    reason: str
    category: Category
    assessment: str


def classify_file(
    rel_path: str,
    *,
    executable: bool = False,
    magic: bytes = b"",
    kind: EntryKind = EntryKind.FILE,
) -> FileTraits:
    if kind is EntryKind.SYMLINK:
        return FileTraits(Category.LINK, why="it is a symbolic link")
    if kind is EntryKind.DIRECTORY:
        return FileTraits(Category.DIRECTORY, why="it is a folder")

    path = PurePosixPath(rel_path)
    name = path.name
    suffix = path.suffix.lower()
    in_app_bundle = any(
        part.lower().endswith(".app") and "MacOS" in path.parts for part in path.parts
    )
    if suffix in EXECUTABLE_EXTENSIONS:
        return FileTraits(Category.EXECUTABLE, why=f"it has the {suffix} extension")
    if magic.startswith(BINARY_MAGIC) and (executable or magic[:2] != b"MZ"):
        return FileTraits(Category.EXECUTABLE, why="its first bytes mark it as a program")
    if in_app_bundle:
        return FileTraits(Category.EXECUTABLE, why="it is inside an app's program folder")

    important_dir = IMPORTANT_CONFIG_DIRS.intersection(path.parts[:-1])
    if name in IMPORTANT_CONFIG_NAMES or name in SSH_PRIVATE_KEY_NAMES:
        return FileTraits(
            Category.CONFIG, True, f"{name} affects sign-in, shell or system behaviour"
        )
    if important_dir:
        folder = sorted(important_dir)[0]
        return FileTraits(
            Category.CONFIG, True, f"it is inside {folder}, which controls access or startup"
        )

    if suffix in SCRIPT_EXTENSIONS:
        return FileTraits(Category.SCRIPT, why=f"it has the {suffix} script extension")
    if magic.startswith(b"#!"):
        return FileTraits(Category.SCRIPT, why="it starts with a script interpreter line")
    if executable:
        return FileTraits(Category.EXECUTABLE, why="it has permission to be executed")

    if suffix in IMPORTANT_CONFIG_EXTENSIONS or name.startswith(".env."):
        return FileTraits(
            Category.CONFIG, True, "it holds credentials, certificates or permissions"
        )
    if suffix in CONFIG_EXTENSIONS:
        return FileTraits(Category.CONFIG, why=f"it has the {suffix} settings extension")
    if suffix in DOCUMENT_EXTENSIONS:
        return FileTraits(Category.DOCUMENT, why=f"it has the {suffix} extension")
    return FileTraits(Category.OTHER, why="its type is not specifically recognised")


def _type_level(traits: FileTraits) -> tuple[Level, str]:
    category = traits.category
    if category is Category.EXECUTABLE:
        return Level.HIGH, f"Executable file ({traits.why})"
    if category is Category.CONFIG and traits.important:
        return Level.HIGH, f"Important configuration file ({traits.why})"
    if category is Category.SCRIPT:
        return Level.MEDIUM, f"Script ({traits.why})"
    if category is Category.CONFIG:
        return Level.MEDIUM, f"Configuration file ({traits.why})"
    if category is Category.LINK:
        return Level.MEDIUM, "Symbolic link, which can redirect to another location"
    if category is Category.DOCUMENT:
        return Level.LOW, "Ordinary document or media file"
    if category is Category.DIRECTORY:
        return Level.LOW, "Folder that could not be listed"
    return Level.LOW, "No special file-type rule applies"


def assess(
    event_type: EventType, importance: Level, *traits: FileTraits
) -> Assessment:
    """Rate an event. Pass traits for both names of a rename; the highest counts."""
    if not traits:
        raise ValueError("At least one FileTraits value is required")
    chosen = max(traits, key=lambda item: _type_level(item)[0].rank)
    type_level, type_reason = _type_level(chosen)
    folder_reason = f"the folder is marked {importance.value} importance"

    if event_type is EventType.RESTORED:
        return Assessment(
            Level.LOW,
            "Low: the content matches the trusted baseline again.",
            chosen.category,
            ASSESS_CHANGE,
        )

    priority = max(importance, type_level, key=lambda level: level.rank)
    if type_level.rank > importance.rank:
        reason = f"{priority.label}: {type_reason}. This outranks that {folder_reason}."
    else:
        reason = f"{priority.label}: {folder_reason}. File type: {type_reason}."

    if event_type is EventType.CHECK_FAILED:
        label = ASSESS_INCOMPLETE
    elif type_level is not Level.LOW or priority is Level.HIGH:
        label = ASSESS_NOTEWORTHY
    else:
        label = ASSESS_CHANGE
    return Assessment(priority, reason, chosen.category, label)

"""Plain-language explanations built only from facts recorded about an event."""

from __future__ import annotations

from dataclasses import dataclass

from .models import Category, EventType

NOT_A_VERDICT = (
    "A change is not evidence of malware. Sentinel compares file contents; it does "
    "not analyse what a file does and cannot confirm that anything is malicious."
)


@dataclass(frozen=True)
class Explanation:
    what: str
    why: str
    next_steps: str


@dataclass(frozen=True)
class Facts:
    event_type: EventType
    category: Category
    rel_path: str
    old_rel_path: str | None = None
    in_baseline: bool = False
    baseline_hash_known: bool = False
    was_missing: bool = False  # absent at the previous check, present now
    error: str | None = None


_NOUN = {
    Category.EXECUTABLE: "executable file",
    Category.SCRIPT: "script",
    Category.CONFIG: "configuration file",
    Category.DOCUMENT: "file",
    Category.OTHER: "file",
    Category.LINK: "symbolic link",
    Category.DIRECTORY: "folder",
}

_WHY_BY_CATEGORY = {
    Category.EXECUTABLE: "Executable files contain instructions your Mac can run, so an "
    "unplanned change can alter what happens when the program is opened.",
    Category.SCRIPT: "Scripts are readable programs. A small edit can change what they do "
    "the next time they are run.",
    Category.CONFIG: "Configuration files control how software behaves, which can include "
    "who is allowed access or what starts automatically.",
    Category.LINK: "A symbolic link points somewhere else. Changing its target changes "
    "which file programs reach through it. Sentinel does not read the target.",
    Category.DOCUMENT: "An unplanned change to a document may mean it was edited, replaced "
    "or damaged.",
    Category.OTHER: "An unplanned change may mean the file was edited, replaced or damaged.",
    Category.DIRECTORY: "Files in a folder that cannot be listed are not being checked.",
}


def explain(facts: Facts) -> Explanation:
    noun = _NOUN[facts.category]
    builder = {
        EventType.CREATED: _created,
        EventType.MODIFIED: _modified,
        EventType.DELETED: _deleted,
        EventType.RENAMED: _renamed,
        EventType.RESTORED: _restored,
        EventType.CHECK_FAILED: _check_failed,
    }[facts.event_type]
    return builder(facts, noun)


def _investigate(category: Category) -> str:
    base = (
        "If you made or expected this change, no action is needed; rebuild the baseline "
        "when you want it to become the new reference. "
    )
    extra = {
        Category.EXECUTABLE: "Otherwise, check whether an app or system update ran at this "
        "time, confirm where the file came from, and avoid opening it until you know.",
        Category.SCRIPT: "Otherwise, open it in a text editor (without running it) and find "
        "out which person or tool changed it.",
        Category.CONFIG: "Otherwise, review its contents in a text editor and check which "
        "software or person manages it.",
        Category.LINK: "Otherwise, check where the link points (Finder > Get Info) and what "
        "created it.",
    }
    return base + extra.get(
        category,
        "Otherwise, check what you or your apps were doing at this time, and restore a "
        "known good copy from a backup if needed.",
    )


def _created(facts: Facts, noun: str) -> Explanation:
    subject = "executable file" if facts.category is Category.EXECUTABLE else noun
    return Explanation(
        f"This {subject} was not present in the trusted baseline. It appeared in the "
        "monitored folder after the snapshot was taken.",
        _WHY_BY_CATEGORY[facts.category],
        _investigate(facts.category),
    )


def _modified(facts: Facts, noun: str) -> Explanation:
    if facts.category is Category.LINK:
        what = (
            "This symbolic link, or what is stored at this path, differs from what was "
            "recorded before."
        )
    elif facts.in_baseline and facts.baseline_hash_known:
        what = (
            f"The SHA-256 hash of this {noun} differs from the trusted baseline. Its "
            "contents have changed since the snapshot was created."
        )
        if facts.was_missing:
            what = (
                f"This {noun} is present again after being missing, but its SHA-256 hash "
                "differs from the trusted baseline."
            )
    elif facts.in_baseline and facts.was_missing:
        what = (
            f"This {noun} is present again after being missing. The baseline holds no "
            "hash for it, so its contents cannot be compared with the snapshot."
        )
    elif facts.in_baseline:
        what = (
            f"The contents of this {noun} changed since Sentinel last read it. The "
            "baseline holds no hash for it, so it cannot be compared with the snapshot."
        )
    else:
        what = (
            f"The SHA-256 hash of this {noun} changed since it was last observed. It is "
            "not part of the trusted baseline."
        )
    return Explanation(what, _WHY_BY_CATEGORY[facts.category], _investigate(facts.category))


def _deleted(facts: Facts, noun: str) -> Explanation:
    if facts.in_baseline:
        what = (
            f"This {noun} was present in the trusted baseline but is no longer present in "
            "the monitored folder under this path."
        )
    else:
        what = (
            f"This {noun}, which appeared after the baseline was taken, is no longer "
            "present in the monitored folder under this path."
        )
    return Explanation(
        what,
        "A missing file can break software that relies on it, or mean information was "
        "removed. It may also have been moved outside this folder or to a name that "
        "Sentinel is set to ignore.",
        "If you did not delete or move it, check the Trash, recent app activity and your "
        "backups.",
    )


def _renamed(facts: Facts, noun: str) -> Explanation:
    return Explanation(
        f"A {noun} with identical SHA-256 content disappeared from "
        f"“{facts.old_rel_path}” and appeared at “{facts.rel_path}”, so it is reported "
        "as renamed or moved within this folder. Its contents did not change.",
        "A new name or location can break references to the file, and a changed extension "
        "can change how macOS opens it.",
        "Confirm that you or an app moved it. Check that the new extension is what you "
        "expect.",
    )


def _restored(facts: Facts, noun: str) -> Explanation:
    return Explanation(
        f"This {noun} again matches the SHA-256 hash recorded in the trusted baseline, "
        "after previously being changed or missing.",
        "The current content is the same as the reference. The earlier change still "
        "happened and remains in the history.",
        "No action is needed for the current content. If the earlier change was "
        "unexpected, find out what made and then reverted it.",
    )


def _check_failed(facts: Facts, noun: str) -> Explanation:
    reason = facts.error or "Unknown error"
    target = "folder" if facts.category is Category.DIRECTORY else noun
    return Explanation(
        f"The integrity check could not be completed for this {target}: {reason}. "
        "Sentinel does not know whether it has changed.",
        _WHY_BY_CATEGORY[Category.DIRECTORY]
        if facts.category is Category.DIRECTORY
        else "A file that cannot be read cannot be verified against the baseline.",
        "Check the item's permissions (Finder > Get Info). For protected locations, "
        "allow access under System Settings > Privacy & Security > Files and Folders. "
        "Then run an integrity scan again.",
    )

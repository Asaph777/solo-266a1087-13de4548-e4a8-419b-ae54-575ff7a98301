"""Dependency-closure pruning for module-only package downloads.

A pruned export keeps every entry outside ``lib/modules/`` untouched.  Under
``lib/modules/`` only three kinds of entries survive:

1. module files of the requested modules and their transitive dependencies
   (the dependency closure), including every hardlink alias path;
2. the parent directories of those modules (and of ``modules.dep``);
3. the release-relative ``lib/modules/<release>/modules.dep`` file, when the
   version contains one.

Hardlink groups whose carrier path was pruned keep their body: the blob on
disk is never touched, and among the surviving group members a new carrier is
elected (the last member, matching the ingest convention).  Nothing here
mutates the stored manifest — every entry is shallow-copied first.
"""

from .elfmod import module_prefix

_MODULES_ROOT = "lib/modules"


def _parent_dirs(path, out):
    parent = path.rsplit("/", 1)[0] if "/" in path else ""
    while parent:
        out.add(parent)
        if parent == _MODULES_ROOT or "/" not in parent:
            break
        parent = parent.rsplit("/", 1)[0] if "/" in parent else ""


def prune_manifest(manifest, release, kept_names, module_index):
    """Return a filtered, hardlink-reconciled manifest copy."""
    prefix = module_prefix(release)
    dep_path = prefix + "modules.dep"

    kept_paths = set()
    for name in kept_names:
        kept_paths.update(module_index[name]["paths"])

    keep_dirs = set()
    for path in kept_paths:
        _parent_dirs(path, keep_dirs)
    has_dep = any(e.get("path") == dep_path for e in manifest)
    if has_dep:
        _parent_dirs(dep_path, keep_dirs)

    survivors = []
    for entry in manifest:
        path = entry["path"]
        inside = (path == _MODULES_ROOT
                  or path.startswith(_MODULES_ROOT + "/"))
        if not inside:
            survivors.append(dict(entry))
            continue
        etype = entry.get("type")
        if etype == "directory":
            if path in keep_dirs:
                survivors.append(dict(entry))
            continue
        if etype == "regular":
            if path in kept_paths or path == dep_path:
                survivors.append(dict(entry))
            continue
        # Symlinks and any other entry types under lib/modules are dropped.

    _reconcile_hardlinks(survivors)
    return survivors


def _reconcile_hardlinks(entries):
    groups = {}
    for entry in entries:
        if entry.get("type") == "regular" and entry.get("group"):
            groups.setdefault(entry["group"], []).append(entry)

    for members in groups.values():
        if len(members) == 1:
            only = members[0]
            only["group"] = None
            only["nlink"] = 1
            only["carrier"] = True
            continue
        for member in members:
            member["nlink"] = len(members)
            member["carrier"] = False
        # Elect the last surviving member as the single body carrier; every
        # member already carries the shared blob_id from the stored manifest.
        members[-1]["carrier"] = True

    # Standalone regular files always carry their own body.
    for entry in entries:
        if entry.get("type") == "regular" and not entry.get("group"):
            entry["carrier"] = True

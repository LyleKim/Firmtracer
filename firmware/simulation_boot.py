"""Packet Tracer boot-image metadata and conservative IOS release comparison."""

import re


BOOT_FILE = re.compile(
    r"(?:flash:/?)?(?P<platform>c[0-9]+[a-z]*)-[a-z0-9-]+\.(?:SPA\.)?"
    r"(?P<major>[0-9]{2})(?P<minor>[0-9])-(?P<build>[0-9]+[a-z]?)\."
    r"(?P<train>[a-z]+)(?P<patch>[0-9]*)\.bin", re.IGNORECASE,
)
RELEASE = re.compile(r"([0-9]+)\.([0-9]+)\(([0-9]+)([a-z]?)\)([a-z]+)([0-9]*)", re.IGNORECASE)
XE_RELEASE = re.compile(r"([0-9]+)\.([0-9]+)\.([0-9]+)([a-z]?)", re.IGNORECASE)
XE_BOOT_FILE = re.compile(
    r"(?:flash:/?)?(?P<platform>[a-z][a-z0-9]+)-[a-z0-9_-]+\."
    r"(?P<release>[0-9]+\.[0-9]+\.[0-9]+[a-z]?)\.SPA\.(?:bin|pkg)", re.IGNORECASE,
)


def read_simulated_boot_files(root):
    """Read the boot reference from decoded XML, without reading configs or flash content."""
    return {
        engine.findtext("NAME"): engine.findtext("CURRENT_BOOT_FILE").strip()
        for engine in root.findall("./NETWORK/DEVICES/DEVICE/ENGINE")
        if (engine.findtext("CURRENT_BOOT_FILE") or "").strip()
    }


def boot_version(boot_file, profile):
    if not profile or not boot_file:
        return None
    xe = XE_BOOT_FILE.fullmatch(boot_file)
    if xe and xe["platform"].lower() == profile.boot_platform:
        release = XE_RELEASE.fullmatch(xe["release"])
        return ".".join(str(int(release[i])) for i in range(1, 4)) + release[4].lower()
    match = BOOT_FILE.fullmatch(boot_file or "")
    if not (profile and match and match["platform"].lower() == profile.boot_platform):
        return None
    return f'{match["major"]}.{match["minor"]}({match["build"].lower()}){match["train"].upper()}{match["patch"]}'


def release_relation(reference, baseline):
    xe_target, xe_current = (XE_RELEASE.fullmatch(value) for value in (reference, baseline))
    if xe_target and xe_current:
        left, right = (
            (*(int(match[i]) for i in range(1, 4)), match[4].lower())
            for match in (xe_target, xe_current)
        )
        return "newer" if left > right else "older" if left < right else "same"
    target, current = (RELEASE.fullmatch(value) for value in (reference, baseline))
    if not target or not current:
        return "incomparable_release"
    if target.group(1, 2, 5) != current.group(1, 2, 5):
        return "different_train"
    if target[3] == current[3] and target[4] != current[4]:
        return "incomparable_release"
    left = (int(target[3]), int(target[6] or 0))
    right = (int(current[3]), int(current[6] or 0))
    return "newer" if left > right else "older" if left < right else "same"


def assess_simulated_boot(boot_file, profile, evidence):
    if profile and profile.simulated_endpoint:
        return {"status": "not_applicable"}
    version = boot_version(boot_file, profile)
    if not version:
        return {"status": "boot_file_unrecognized" if boot_file else "boot_file_missing",
                "boot_file": boot_file}
    references = {
        (fact["release"], fact["source"]): False
        for fact in evidence.get("archive_facts", []) if fact["kind"] == "release" and fact["release"]
    }
    references.update(
        ((release, fact["source"]), True)
        for fact in evidence.get("archive_facts", []) if fact["kind"] == "recommendation"
        for release in fact["recommended_releases"]
    )
    references.update(
        ((fact["release"], fact["source"]), fact.get("recommendation", False))
        for fact in evidence.get("archive_assist", {}).get("citations", [])
    )
    comparisons = [
        {"release": release, "source": source, "relation": release_relation(release, version)}
        | ({"recommendation": True} if references[release, source] else {})
        for release, source in sorted(references)
    ]
    status = "recommended_target_unverified"
    if profile.retired:
        status = "product_retired"
    elif any(row["relation"] == "newer" and row.get("recommendation") for row in comparisons):
        status = "recommended_upgrade_review"
    elif any(row["relation"] == "newer" for row in comparisons):
        status = "newer_release_review"
    elif any(row.get("recommendation") for row in comparisons) and all(
        row["relation"] in {"same", "older"} for row in comparisons if row.get("recommendation")
    ):
        status = "no_newer_documented_recommendation"
    return {
        "status": status,
        "boot_file": boot_file, "version": version, "source": "DEVICE/ENGINE/CURRENT_BOOT_FILE",
        "comparisons": comparisons,
    }

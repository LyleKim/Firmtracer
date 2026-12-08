"""Reviewed public Cisco archive facts for exact topology model identities."""

from dataclasses import dataclass


@dataclass(frozen=True)
class ArchiveFact:
    kind: str
    source: str
    text: str
    release: str | None = None
    images: tuple[str, ...] = ()


@dataclass(frozen=True)
class ModelProfile:
    model: str
    aliases: tuple[str, ...] = ()
    facts: tuple[ArchiveFact, ...] = ()
    simulated_endpoint: bool = False


PROFILES = (
    ModelProfile("1841", ("CISCO1841",), (
        ArchiveFact(
            "release",
            "https://www.cisco.com/c/en/us/td/docs/ios/12_4/12_4x/release/notes/rn1841XE.pdf#page=3",
            "Cisco 1841 release notes list these image names for Cisco IOS 12.4(6)XE.",
            "12.4(6)XE",
            ("c1841-ipbase-mz", "c1841-ipvoice-mz", "c1841-entbase-mz", "c1841-advsecurityk9-mz",
             "c1841-spservicesk9-mz", "c1841-entservicesk9-mz", "c1841-advipservicesk9-mz",
             "c1841-adventerprisek9-mz"),
        ),
        ArchiveFact(
            "release",
            "https://www.cisco.com/c/en/us/td/docs/ios/15_1/release/notes/1511xbrn.pdf#page=2",
            "Cisco lists the 1841 as supported hardware for the LISP-specific 15.1XB train.",
            "15.1XB",
        ),
        ArchiveFact(
            "lifecycle",
            "https://www.cisco.com/c/en/us/support/routers/retired.html",
            "Cisco lists the 1800 Integrated Services Routers as retired and no longer supported.",
        ),
    )),
    ModelProfile("2950T-24", ("CATALYST 2950T-24", "WS-C2950T-24", "CATALYST 2950T 24 SWITCH"), (
        ArchiveFact(
            "release",
            "https://www.cisco.com/c/dam/en/us/td/docs/switches/lan/catalyst2955/software/release/12_1_12c_ea1/command/reference/cr2955.pdf#page=11",
            "Cisco's IOS 12.1(12c)EA1 command reference lists Catalyst 2950T-24 with the EI feature set.",
            "12.1(12c)EA1",
        ),
        ArchiveFact(
            "lifecycle",
            "https://www.cisco.com/c/en/us/support/switches/retired.html",
            "Cisco lists the Catalyst 2950 Series as retired and no longer supported.",
        ),
    )),
    ModelProfile("PC-PT", simulated_endpoint=True),
)

MODEL_PROFILES = {
    alias: profile
    for profile in PROFILES
    for alias in (profile.model, *profile.aliases)
}

"""Reviewed public Cisco archive facts for exact topology model identities."""

from dataclasses import dataclass


@dataclass(frozen=True)
class ArchiveFact:
    kind: str
    source: str
    text: str
    release: str | None = None
    images: tuple[str, ...] = ()
    document_text: str | None = None
    recommended_releases: tuple[str, ...] = ()
    support_ends: str | None = None
    product_id: str | None = None


@dataclass(frozen=True)
class ModelProfile:
    model: str
    aliases: tuple[str, ...] = ()
    facts: tuple[ArchiveFact, ...] = ()
    simulated_endpoint: bool = False
    boot_platform: str | None = None
    retired: bool = False
    public_model: str | None = None
    lab_product_ids: tuple[str, ...] = ()


PROFILES = (
    ModelProfile("1841", ("CISCO1841",), (
        ArchiveFact(
            "release",
            "https://www.cisco.com/c/en/us/td/docs/ios/12_4/12_4x/release/notes/rn1841XE.pdf#page=2",
            "Cisco 1841 release notes list these image names for Cisco IOS 12.4(6)XE.",
            "12.4(6)XE",
            ("c1841-ipbase-mz", "c1841-ipvoice-mz", "c1841-entbase-mz", "c1841-advsecurityk9-mz",
             "c1841-spservicesk9-mz", "c1841-entservicesk9-mz", "c1841-advipservicesk9-mz",
             "c1841-adventerprisek9-mz"),
            "Cisco IOS Release 12.4(6)XE\n"
            "Table 1 — Cisco 1841 Modular Router\n"
            "Feature Set | Image | Flash | RAM\n"
            "IP Base | c1841-ipbase-mz | 64 MB | 128 MB\n"
            "IP Voice | c1841-ipvoice-mz | 64 MB | 192 MB\n"
            "Enterprise Base | c1841-entbase-mz | 32 MB | 128 MB\n"
            "Advanced Security | c1841-advsecurityk9-mz | 64 MB | 192 MB\n"
            "SP Services | c1841-spservicesk9-mz | 64 MB | 192 MB\n"
            "Enterprise Services | c1841-entservicesk9-mz | 64 MB | 192 MB\n"
            "Advanced IP Services | c1841-advipservicesk9-mz | 64 MB | 192 MB\n"
            "Advanced Enterprise Services | c1841-adventerprisek9-mz | 64 MB | 192 MB",
        ),
        ArchiveFact(
            "release",
            "https://www.cisco.com/c/en/us/td/docs/ios/15_1/release/notes/1511xbrn.pdf#page=2",
            "Cisco lists the 1841 as supported hardware for the LISP-specific 15.1XB train.",
            "15.1XB",
            document_text="Cisco IOS Release 15.1XB\nSupported Hardware\n"
                          "Cisco 1800 (Cisco 1801, Cisco 1802, Cisco 1803, Cisco 1805, "
                          "Cisco 1811, Cisco 1812, Cisco 1841, Cisco 1861)",
        ),
        ArchiveFact(
            "lifecycle",
            "https://www.cisco.com/c/en/us/support/routers/retired.html",
            "Cisco lists the 1800 Integrated Services Routers as retired and no longer supported.",
        ),
    ), boot_platform="c1841", retired=True),
    ModelProfile("2950T-24", ("CATALYST 2950T-24", "WS-C2950T-24", "CATALYST 2950T 24 SWITCH"), (
        ArchiveFact(
            "release",
            "https://www.cisco.com/c/dam/en/us/td/docs/switches/lan/catalyst2955/software/release/12_1_12c_ea1/command/reference/cr2955.pdf#page=11",
            "Cisco's IOS 12.1(12c)EA1 command reference lists Catalyst 2950T-24 with the EI feature set.",
            "12.1(12c)EA1",
            document_text="Catalyst 2950 and Catalyst 2955 Switch Command Reference\n"
                          "Cisco IOS Release 12.1(12c)EA1\n"
                          "Switch | Software Image\nCatalyst 2950T-24 | EI",
        ),
        ArchiveFact(
            "lifecycle",
            "https://www.cisco.com/c/en/us/support/switches/retired.html",
            "Cisco lists the Catalyst 2950 Series as retired and no longer supported.",
        ),
    ), boot_platform="c2950", retired=True),
    ModelProfile("PC-PT", simulated_endpoint=True),
    ModelProfile("POWER DISTRIBUTION DEVICE", simulated_endpoint=True),
    ModelProfile("NETWORKCONTROLLER", simulated_endpoint=True),
    ModelProfile("2811", ("CISCO2811",), (
        ArchiveFact(
            "lifecycle",
            "https://www.cisco.com/c/en_intl/obsolete/routers/cisco-2800-series-integrated-services-routers.html",
            "Cisco 2811이 속한 2800 ISR 시리즈는 지원이 종료됐습니다.",
        ),
    ), boot_platform="c2800nm", retired=True),
    ModelProfile("2960-24TT", ("WS-C2960-24TT-L", "CATALYST 2960-24TT-L"), (
        ArchiveFact(
            "lifecycle",
            "https://www.cisco.com/c/en/us/support/switches/catalyst-2960-series-switches/series.html",
            "Catalyst 2960-24TT-L은 Cisco 지원이 종료됐습니다.",
        ),
    ), boot_platform="c2960", retired=True),
    ModelProfile("2901", ("CISCO2901",), (
        ArchiveFact(
            "lifecycle",
            "https://www.cisco.com/c/en/us/support/routers/2900-series-integrated-services-routers-isr/series.html",
            "Cisco 2901이 속한 2900 ISR 시리즈는 지원이 종료됐습니다.",
        ),
    ), boot_platform="c2900", retired=True),
    ModelProfile("PT8200", facts=(
        ArchiveFact(
            "software_lifecycle",
            "https://www.cisco.com/c/en/us/products/collateral/ios-nx-os-software/ios-xe-17/ios-xe-17-6-x-eol.html",
            "Cisco IOS XE 17.6.x 지원 종료일은 2026-03-31입니다.",
            "17.6.x", support_ends="2026-03-31",
        ),
        ArchiveFact(
            "recommendation",
            "https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-xe-16/215567-recommended-releases-for-asr1000-isr400.html",
            "Cisco's Catalyst 8200 series recommendations depend on feature requirements.",
            document_text="Platform | Recommended IOS XE Release | Notes\n"
                          "Catalyst 8200 | 17.12.8 or 17.15.6 | Depending on feature requirements.",
            recommended_releases=("17.12.8", "17.15.6"),
        ),
        ArchiveFact(
            "upgrade_condition",
            "https://www.cisco.com/c/en/us/support/docs/routers/catalyst-8300-edge-platform/225727-upgrade-software-on-catalyst-8000-edge.html",
            "Cisco cautions against a direct upgrade to 17.15.x or 17.18.x with ROMMON below 17.6(8.1r).",
        ),
        ArchiveFact(
            "restart",
            "https://www.cisco.com/c/en/us/support/docs/routers/catalyst-8300-edge-platform/225727-upgrade-software-on-catalyst-8000-edge.html",
            "IOS XE 전체 이미지 교체 시 재시작이 필요합니다. Cisco 절차는 번들 모드에서 수동 재시작, 설치 모드에서 이미지 활성화 시 재시작을 명시합니다.",
        ),
        ArchiveFact(
            "release_change",
            "https://www.cisco.com/c/en/us/td/docs/routers/cloud_edge/c8300/rel_notes/17-15-x/cat8200-and-8300-rel-notes-xe-17-15-x.html",
            "17.15 계열에 NAT 자원 관리 개선이 도입됐습니다. 이 샘플에 해당 기능 변경이 필요한지는 확인되지 않았습니다.",
            "17.15.1a",
        ),
        ArchiveFact(
            "security_change",
            "https://www.cisco.com/c/en/us/support/docs/field-notices/725/fn72510.html",
            "Catalyst 8000의 IOS XE 17.11.1a 이상에서는 취약한 IPsec 알고리즘이 기본 차단됩니다. "
            "샘플의 IPsec 사용 여부는 미확인입니다. 사용한다면 양쪽 피어의 암호 설정과 터널 재협상을 검증합니다.",
        ),
        ArchiveFact(
            "upgrade_condition",
            "https://www.cisco.com/c/en/us/support/docs/routers/catalyst-8300-edge-platform/225727-upgrade-software-on-catalyst-8000-edge.html",
            "C8200-1N-4T의 최소 ROMMON은 IOS XE 17.12.x에서 17.4(1r), 17.15.x에서 17.6(8.1r)입니다.",
            product_id="C8200-1N-4T",
        ),
        ArchiveFact(
            "upgrade_condition",
            "https://www.cisco.com/c/en/us/support/docs/routers/catalyst-8300-edge-platform/225727-upgrade-software-on-catalyst-8000-edge.html",
            "C8200L-1N-4T의 최소 ROMMON은 IOS XE 17.12.x에서 17.5(1.1r), 17.15.x에서 17.6(8.1r)입니다.",
            product_id="C8200L-1N-4T",
        ),
    ), boot_platform="c8000be", public_model="Catalyst 8200", lab_product_ids=("C8200-1N-4T", "C8200L-1N-4T")),
    ModelProfile("IR1101", facts=(
        ArchiveFact(
            "software_lifecycle",
            "https://www.cisco.com/c/en/us/products/collateral/ios-nx-os-software/ios-xe-17/ios-xe-17-10-x-eol.html",
            "Cisco IOS XE 17.10.x 지원 종료일은 2026-07-31입니다.",
            "17.10.x", support_ends="2026-07-31",
        ),
        ArchiveFact(
            "release",
            "https://www.cisco.com/c/en/us/td/docs/routers/IIoT/release-notes/17-15-1/b-17-15-1-release-notes-iot-router.html",
            "Cisco lists the IR1101 Universal image for IOS XE 17.15.4.",
            "17.15.4",
            ("ir1101-universalk9.17.15.04.SPA.bin",),
            document_text="Software Images for Cisco IOS XE, Release 17.15.4\n"
                          "IR1101 | Universal | ir1101-universalk9.17.15.04.SPA.bin",
        ),
        ArchiveFact(
            "upgrade_condition",
            "https://www.cisco.com/c/en/us/support/docs/routers/sd-wan/222832-troubleshoot-ir1101-firmware-upgrade-iss.html",
            "Cisco documents that upgrades from 17.10/17.11 on IR1101 in SD-WAN Controller mode may fail "
            "because of insufficient flash space. Check operating mode and the documented upgrade path.",
        ),
        ArchiveFact(
            "restart",
            "https://www.cisco.com/c/en/us/td/docs/IIOT/routers/IR1101/software/configuration/guide/b-cisco-ir1101-scg/m-new-cisco-ios-xe-installation-methods.html",
            "Cisco의 전체 IOS XE 이미지 설치 절차에서는 새 패키지를 활성화할 때 장비를 재시작합니다.",
        ),
        ArchiveFact(
            "release_change",
            "https://www.cisco.com/c/en/us/td/docs/routers/IIoT/release-notes/17-15-1/b-17-15-1-release-notes-iot-router.html",
            "17.15.4는 IR1101의 WANMON 레벨 2 복구 실패 문제(CSCwo91346)를 수정합니다. 샘플에서 이 기능을 사용하는지는 확인되지 않았습니다.",
            "17.15.4",
        ),
        ArchiveFact(
            "security_change",
            "https://www.cisco.com/c/en/us/support/docs/field-notices/725/fn72510.html",
            "IR1101의 IOS XE 17.14.1 이상에서는 취약한 IPsec 알고리즘이 기본 차단됩니다. "
            "샘플의 IPsec 사용 여부는 미확인입니다. 사용한다면 양쪽 피어의 암호 설정과 터널 재협상을 검증합니다.",
        ),
    ), boot_platform="ir1101"),
)

MODEL_PROFILES = {
    alias: profile
    for profile in PROFILES
    for alias in (profile.model, *profile.aliases)
}

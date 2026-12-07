from wazuh_report.analyze import family, is_os_bound, section_of
from wazuh_report.wazuh_client import extract_cis_ref, norm_severity


def test_family_strips_versions():
    assert family("Microsoft Windows Desktop Runtime - 8.0.22 (x64)") == "Microsoft Windows Desktop Runtime"
    assert family("Microsoft .NET Host - 8.0.22 (x64)") == "Microsoft .NET Host"
    assert family("PostgreSQL 17") == "PostgreSQL"
    assert family("MySQL Server 8.0") == "MySQL Server"
    assert family("Pillow") == "Pillow"
    assert family("Microsoft Visual Studio Code (User)") == "Microsoft Visual Studio Code (User)"
    assert family("7-Zip") == "7-Zip"  # nothing left after stripping: keep the original


def test_is_os_bound():
    assert is_os_bound("Microsoft Windows 10 Home 10.0.19045.6466")
    assert is_os_bound("linux-image-7.0.0-48-generic")
    assert not is_os_bound("Microsoft Windows Desktop Runtime - 8.0.22 (x64)")
    assert not is_os_bound("Pillow")


def test_section_of_windows_and_other():
    assert section_of("1.2.2", "cis_win10_enterprise") == "Account lockout policy"
    assert section_of("1.1.4", "cis_win10_enterprise") == "Password policy"
    assert section_of("2.3.7.1", "cis_win10_enterprise") == "Security options"
    assert section_of("9.1.1", "cis_win10_enterprise") == "Windows Defender Firewall"
    assert section_of("18.4.2", "cis_win10_enterprise") == "Administrative templates (computer)"
    assert section_of("5.2.1", "cis_ubuntu22-04") == "Section 5"
    assert section_of(None, "cis_win10_enterprise") == "Uncategorised"


def test_norm_severity():
    assert norm_severity("Critical") == "Critical"
    assert norm_severity("high") == "High"
    assert norm_severity("-") == "Unscored"
    assert norm_severity(None) == "Unscored"


def test_extract_cis_ref():
    comp = [{"key": "cis_csc_v8", "value": "5.2"}, {"key": "cis", "value": "1.2.1"}]
    assert extract_cis_ref(comp) == "1.2.1"
    assert extract_cis_ref([{"cis": "9.1.3"}]) == "9.1.3"
    assert extract_cis_ref(None) is None

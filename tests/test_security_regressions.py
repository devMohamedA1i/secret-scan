from sec_secret_scan.core import scan_path, scan_text


def test_detects_aws_sts_and_encrypted_private_key():
    text = "key=ASIA1234567890ABCDEF\n-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    kinds = {f.kind for f in scan_text(text)}
    assert "aws_access_key" in kinds
    assert "private_key" in kinds


def test_scan_path_skips_symlinks(tmp_path):
    secret_file = tmp_path / "outside.txt"
    secret_file.write_text("AKIA1234567890ABCDEF\n")
    scan_dir = tmp_path / "repo"
    scan_dir.mkdir()
    (scan_dir / "link.txt").symlink_to(secret_file)
    assert scan_path(scan_dir) == []

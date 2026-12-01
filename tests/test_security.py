"""SecureSubprocess allowlist validation, incl. the xattr flag-order case."""

from starship_security import SecureSubprocess


def test_xattr_with_flag_before_path():
    # check_xprotect calls ['xattr', '-l', path]: the validator must find
    # the path after the flag, not mistake '-l' for the path.
    assert SecureSubprocess.validate_command(
        ['xattr', '-l', '/System/Library/CoreServices/XProtect.bundle']) is True
    assert SecureSubprocess.validate_command(
        ['xattr', '-l', '/Library/Apple/System/Library/CoreServices/XProtect.bundle']) is True


def test_xattr_rejects_other_paths():
    assert SecureSubprocess.validate_command(['xattr', '-l', '/etc/passwd']) is False
    assert SecureSubprocess.validate_command(['xattr', '-l']) is False


def test_allowed_and_forbidden_commands():
    assert SecureSubprocess.validate_command(['pgrep', '-f', 'Intego']) is True
    assert SecureSubprocess.validate_command(['csrutil', 'status']) is True
    assert SecureSubprocess.validate_command(['rm', '-rf', '/']) is False
    assert SecureSubprocess.validate_command(['curl', 'https://example.com']) is False
    assert SecureSubprocess.validate_command(['notacommand']) is False
    assert SecureSubprocess.validate_command([]) is False

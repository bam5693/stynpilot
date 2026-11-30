import os

import pytest

from stynpilot.service_startup import change


def test_startup_changes_only_the_link_created_by_the_manager(tmp_path):
    unit = "demo.service"
    fragment = tmp_path / unit
    fragment.write_text("[Service]\nExecStart=/usr/bin/true\n")
    wants = tmp_path / ".config/systemd/user/default.target.wants"
    other = wants.parent / "fixture.target.wants"
    other.mkdir(parents=True)
    for parent in (tmp_path / ".config", tmp_path / ".config/systemd", wants.parent):
        parent.chmod(0o700)
    owner_link = other / unit
    owner_link.symlink_to(fragment)
    change(str(tmp_path), "enable", unit, str(fragment))
    assert os.readlink(wants / unit) == str(fragment)
    change(str(tmp_path), "disable", unit, str(fragment))
    assert not (wants / unit).is_symlink()
    assert owner_link.is_symlink()
    (wants / unit).symlink_to(fragment)
    with pytest.raises(FileNotFoundError):
        change(str(tmp_path), "disable", unit, str(fragment))
    assert (wants / unit).is_symlink()

"""Opt-in real OCI boot-transport/network-family regression tests.

See doc/rtd/development/oracle_boot_matrix.rst for configuration and evidence.
Each invocation owns one guest; run matrix cells sequentially or independently.
"""

import hashlib
import ipaddress
import json
import os
import re
import shlex
from pathlib import Path

import pytest

from tests.integration_tests import integration_settings
from tests.integration_tests.datasources.test_oracle_ipv6_boot import (
    SERVICE,
    SNAPSHOT,
)
from tests.integration_tests.instances import CloudInitSource

pytestmark = pytest.mark.skipif(
    integration_settings.PLATFORM != "oci"
    or not os.environ.get("CLOUD_INIT_OCI_MATRIX_CONFIG"),
    reason="Requires explicit OCI boot matrix configuration and credentials",
)

# Resolve the root's actual block-device ancestors, rather than counting an
# unrelated attached iSCSI data volume as proof of an iSCSI root.
ROOT_EVIDENCE = """python3 - <<'PY'
import glob, json, os, subprocess
root = subprocess.check_output(
    ['findmnt', '-nro', 'SOURCE', '/'], text=True).strip()
tree = json.loads(subprocess.check_output(
    ['lsblk', '-s', '-J', '-p', '-o', 'NAME,TYPE,TRAN', root], text=True))
ancestors = []
def visit(nodes):
    for node in nodes:
        name = os.path.basename(os.path.realpath(node['name']))
        ancestors.append({'name': node['name'], 'type': node['type'],
            'sysfs': os.path.realpath('/sys/class/block/' + name)})
        visit(node.get('children', []))
visit(tree['blockdevices'])
sessions = []
for path in glob.glob('/sys/class/iscsi_session/session*'):
    item = {'name': os.path.basename(path)}
    for key in ['targetname', 'state']:
        try:
            with open(path + '/' + key) as f: item[key] = f.read().strip()
        except OSError: pass
    item['connections'] = []
    pattern = '/sys/class/iscsi_connection/connection' + item['name'][7:]
    for conn in glob.glob(pattern + ':*'):
        detail = {}
        for key in ['address', 'persistent_address', 'port']:
            try:
                with open(conn + '/' + key) as f:
                    detail[key] = f.read().strip()
            except OSError: pass
        item['connections'].append(detail)
    sessions.append(item)
flags = {}
for path in glob.glob('/sys/firmware/ibft/target*/flags'):
    with open(path) as f: flags[path] = f.read().strip()
print(json.dumps({'root': root, 'ancestors': ancestors,
                  'sessions': sessions, 'ibft_flags': flags}))
PY
"""

ROUTE_NAMESPACE_CHECK = """unshare --net python3 - <<'PY'
import json, subprocess
from types import SimpleNamespace
from unittest.mock import patch
from cloudinit.net.ephemeral import EphemeralIPv6Network

def ip(*args):
    return subprocess.check_output(['ip', *args], text=True)
def routes():
    return json.loads(ip('-j', '-6', 'route', 'show', 'exact',
                         address + '/128'))
address = 'fd00:c1::a9fe:a9fe'
nic = 'ci-route-check'
ip('link', 'add', nic, 'type', 'dummy')
try:
    ip('link', 'set', nic, 'up')
    ip('-6', 'address', 'add', 'fe80::123/64', 'dev', nic, 'nodad')
    for metric in ['512', '2048']:
        ip('-6', 'route', 'add', address, 'dev', nic,
           'metric', metric, 'proto', 'static')
    baseline = routes()
    print(json.dumps({'baseline': baseline}), flush=True)
    # sysfs is mounted in the parent namespace; only this operstate read is
    # substituted. Address, route add/delete and the kernel RIB are real.
    with patch('cloudinit.net.ephemeral.net.read_sys_net', return_value='up'):
        with EphemeralIPv6Network(SimpleNamespace(), nic, address):
            during = routes()
            print(json.dumps({'during': during}), flush=True)
            assert len(during) == len(baseline) + 1
            owned = next(r for r in during if r not in baseline)
        after = routes()
        print(json.dumps({'after': after}), flush=True)
        assert after == baseline, 'Removed a pre-existing route or leaked ours'
        with EphemeralIPv6Network(SimpleNamespace(), nic, address):
            ip('-6', 'route', 'del', address, 'dev', nic,
               'metric', str(owned['metric']), 'proto', owned['protocol'])
            ip('-6', 'route', 'add', address, 'dev', nic,
               'metric', str(owned['metric']), 'proto', 'boot')
            replaced = routes()
        print(json.dumps({'replacement_preserved': routes()}), flush=True)
        assert routes() == replaced, 'Deleted replacement from another owner'
finally:
    ip('link', 'del', nic)
PY
"""


def _save_command(client, directory, name, command):
    result = client.execute(command, use_sudo=True)
    (directory / name).write_text(result.stdout + result.stderr)
    return result


def _capture(client, directory, phase):
    directory = directory / phase
    directory.mkdir(parents=True, exist_ok=True)
    result = _save_command(client, directory, "root.json", ROOT_EVIDENCE)
    assert result.ok, result.stderr
    root = json.loads(result.stdout)
    for name, command in {
        "cloud-init.log": "cat /var/log/cloud-init.log",
        "network.txt": "ip -details address; ip -4 route show table all; "
        "ip -6 route show table all; iscsiadm -m session -P 3",
        "journal.txt": "journalctl -b -o short-monotonic --no-pager",
        "versions.txt": "uname -a; cat /etc/os-release /proc/cmdline; "
        "dpkg-query -W cloud-init cloud-init-base systemd dracut-core "
        "initramfs-tools open-iscsi; "
        "ls -l /run/net-* /run/initramfs/open-iscsi.interface; "
        "lsinitramfs /boot/initrd.img-$(uname -r)",
        "netplan.txt": "cat /etc/netplan/*.yaml; "
        "cat /run/systemd/network/*.network",
        "boot-id.txt": "cat /proc/sys/kernel/random/boot_id",
        "early-network.txt": "cat /var/tmp/oracle-ipv6-early/"
        "$(cat /proc/sys/kernel/random/boot_id)/network.txt",
        "imds-route.json": "ip -j -6 route show exact "
        "fd00:c1::a9fe:a9fe/128",
        "addresses.json": "ip -j address show",
        "hardware.txt": "cat /sys/class/dmi/id/sys_vendor "
        "/sys/class/dmi/id/product_name; lspci -nnk; "
        "lsblk -o NAME,TYPE,TRAN,MOUNTPOINTS; "
        "ls -l /sys/class/net/*/device/driver",
    }.items():
        _save_command(client, directory, name, command)
    return root


def _assert_transport(root, config):
    iscsi_root = any("/session" in node["sysfs"] for node in root["ancestors"])
    assert iscsi_root == (config["boot_volume_type"] == "ISCSI"), root
    if iscsi_root:
        root_sessions = {
            match.group(1)
            for node in root["ancestors"]
            if (match := re.search(r"/(session\d+)/", node["sysfs"]))
        }
        sessions = [
            item for item in root["sessions"] if item["name"] in root_sessions
        ]
        expected = (
            "fd00:c1::a9fe:205"
            if config["family"] == "ipv6"
            else "169.254.0.2"
        )
        assert any(
            conn.get("address") == expected
            for session in sessions
            for conn in session["connections"]
        ), root


def _console(instance, directory):
    """Capture even when the guest cannot mount root or accept SSH."""
    import oci  # OCI dependency is only required for explicitly enabled runs.

    history = None
    try:
        history = instance.compute_client.capture_console_history(
            oci.core.models.CaptureConsoleHistoryDetails(
                instance_id=instance.id
            ),
            retry_strategy=oci.retry.DEFAULT_RETRY_STRATEGY,
        ).data
        oci.wait_until(
            instance.compute_client,
            instance.compute_client.get_console_history(history.id),
            "lifecycle_state",
            "SUCCEEDED",
            max_wait_seconds=60,
            max_interval_seconds=2,
        )
        response = instance.compute_client.get_console_history_content(
            history.id, retry_strategy=oci.retry.DEFAULT_RETRY_STRATEGY
        )
        (directory / "serial-console.txt").write_bytes(response.data.content)
    except Exception as error:  # pylint: disable=broad-except
        (directory / "serial-capture-error.txt").write_text(str(error))
    finally:
        if history:
            try:
                instance.compute_client.delete_console_history(
                    history.id, retry_strategy=oci.retry.DEFAULT_RETRY_STRATEGY
                )
            except Exception as error:  # pylint: disable=broad-except
                (directory / "serial-cleanup-error.txt").write_text(str(error))


@pytest.fixture(scope="module")
def matrix_boots(session_cloud, tmp_path_factory):
    """Boot one explicitly configured guest and retain all phase evidence."""
    import oci

    config = json.loads(
        Path(os.environ["CLOUD_INIT_OCI_MATRIX_CONFIG"]).read_text()
    )
    assert config["family"] in ("ipv4", "ipv6", "dual")
    assert config["boot_volume_type"] in ("ISCSI", "PARAVIRTUALIZED")
    assert config["network_type"] in ("VFIO", "PARAVIRTUALIZED")
    fresh_image = os.environ.get("OCI_MATRIX_FRESH_IMAGE") == "1"
    assert fresh_image or integration_settings.CLOUD_INIT_SOURCE == "NONE", (
        "Use OCI_MATRIX_PACKAGE for staged installation; keep source NONE "
        "to observe the stock image before making changes"
    )
    directory = Path(
        os.environ.get(
            "OCI_MATRIX_EVIDENCE", str(tmp_path_factory.mktemp("oci-matrix"))
        )
    )
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "requested.json").write_text(json.dumps(config, indent=2))
    options = oci.core.models.LaunchOptions(
        boot_volume_type=config["boot_volume_type"],
        network_type=config["network_type"],
    )
    kwargs = {"subnet_id": config["subnet_id"], "launch_options": options}
    bare_metal = integration_settings.INSTANCE_TYPE.startswith("BM.")
    if bare_metal:
        # VM emulation options do not select bare-metal physical devices.
        # Require the observed shape and actual guest root transport instead.
        kwargs["launch_options"] = None
    if config.get("shape_config"):
        kwargs["shape_config"] = (
            oci.core.models.LaunchInstanceShapeConfigDetails(
                **config["shape_config"]
            )
        )
    with session_cloud.launch(wait=False, launch_kwargs=kwargs) as client:
        instance = client.instance
        try:
            observed = instance.compute_client.get_instance(instance.id).data
            (directory / "instance.json").write_text(
                json.dumps(oci.util.to_dict(observed), indent=2, default=str)
            )
            assert observed.shape == integration_settings.INSTANCE_TYPE
            if not bare_metal:
                assert (
                    observed.launch_options.boot_volume_type
                    == config["boot_volume_type"]
                )
                assert (
                    observed.launch_options.network_type
                    == config["network_type"]
                )
            # pycloudlib expresses SSH readiness in minutes, not seconds.
            instance.ready_timeout = config.get("ready_timeout_minutes", 4)
            instance.wait()
            attachments = instance.compute_client.list_vnic_attachments(
                compartment_id=instance.compartment_id,
                instance_id=instance.id,
            ).data
            vnics = [
                instance.network_client.get_vnic(item.vnic_id).data
                for item in attachments
            ]
            (directory / "vnics.json").write_text(
                json.dumps([oci.util.to_dict(v) for v in vnics], indent=2)
            )
            primary = next(v for v in vnics if v.is_primary)
            config["expected_ipv4"] = primary.private_ip
            config["expected_ipv6"] = primary.ipv6_addresses or []
            assert primary.subnet_id == config["subnet_id"]
            assert bool(primary.private_ip) == (config["family"] != "ipv6")
            assert bool(primary.ipv6_addresses) == (config["family"] != "ipv4")
            stock_root = _capture(client, directory, "image-boot")
            _assert_transport(stock_root, config)
            client.write_to_file(
                "/usr/local/sbin/oracle-ipv6-snapshot", SNAPSHOT
            )
            client.write_to_file(
                "/etc/systemd/system/oracle-ipv6-snapshot.service", SERVICE
            )
            assert client.execute(
                "chmod +x /usr/local/sbin/oracle-ipv6-snapshot && "
                "systemctl daemon-reload && "
                "systemctl enable oracle-ipv6-snapshot.service"
            ).ok
            package = os.environ.get("OCI_MATRIX_PACKAGE")
            if package and not fresh_image:
                package = Path(package).resolve()
                (directory / "package.json").write_text(
                    json.dumps(
                        {
                            "path": str(package),
                            "sha256": hashlib.sha256(
                                package.read_bytes()
                            ).hexdigest(),
                        },
                        indent=2,
                    )
                )
                original = integration_settings.CLOUD_INIT_SOURCE
                try:
                    integration_settings.CLOUD_INIT_SOURCE = str(package)
                    client.install_new_cloud_init(
                        CloudInitSource.DEB_PACKAGE, clean=False
                    )
                finally:
                    integration_settings.CLOUD_INIT_SOURCE = original
                remote = shlex.quote("/var/tmp/" + package.name)
                installed = _save_command(
                    client,
                    directory,
                    "installed-package.txt",
                    f"set -eu; name=$(dpkg-deb -f {remote} Package); "
                    f"wanted=$(dpkg-deb -f {remote} Version); "
                    "actual=$(dpkg-query -W -f='${Version}' \"$name\"); "
                    "printf 'package=%s expected=%s installed=%s\\n' "
                    '"$name" "$wanted" "$actual"; '
                    'test "$wanted" = "$actual"; '
                    f"sha256sum {remote}; "
                    "sha256sum /usr/lib/python3/dist-packages/cloudinit/"
                    "net/ephemeral.py /usr/lib/python3/dist-packages/"
                    "cloudinit/sources/DataSourceOracle.py "
                    "/usr/lib/python3/dist-packages/cloudinit/url_helper.py",
                )
                assert installed.ok
                assert hashlib.sha256(package.read_bytes()).hexdigest() in (
                    installed.stdout
                )
            roots = (
                {"image-boot": stock_root}
                if fresh_image or not package
                else {}
            )
            previous_boot = (
                (directory / "image-boot" / "boot-id.txt").read_text().strip()
            )
            for phase in ("clean-boot", "stop-start"):
                # Preserve generated networking on remote root. Its handoff is
                # part of the contract; deleting it blindly can sever storage.
                assert client.execute("cloud-init clean --logs").ok
                if phase == "clean-boot":
                    client.restart()
                else:
                    instance.compute_client.instance_action(
                        instance.id, "SOFTSTOP"
                    )
                    instance.wait_for_stop()
                    instance.start()
                roots[phase] = _capture(client, directory, phase)
                boot_id = (
                    (directory / phase / "boot-id.txt").read_text().strip()
                )
                assert boot_id and boot_id != previous_boot, phase
                previous_boot = boot_id
            yield client, config, directory, roots
        finally:
            _console(instance, directory)


def test_requested_root_transport_survives_boots(matrix_boots):
    _, config, _, roots = matrix_boots
    for root in roots.values():
        _assert_transport(root, config)


def test_iscsi_critical_network_preserved(matrix_boots):
    _, config, directory, roots = matrix_boots
    if config["boot_volume_type"] != "ISCSI":
        pytest.skip("iSCSI root contract")
    for phase, root in roots.items():
        assert any(
            int(value, 0) & 3 == 3 for value in root["ibft_flags"].values()
        ), "Guest did not exercise selected iBFT target classification"
        netplan = (directory / phase / "netplan.txt").read_text()
        assert "critical: true" in netplan, phase


def test_metadata_discovered_locally(matrix_boots):
    _, _, directory, roots = matrix_boots
    for phase in roots:
        log = (directory / phase / "cloud-init.log").read_text()
        assert re.search(
            r"finish: init-local/search-Oracle:.*found local data", log
        ), phase
        assert "timeout cannot be <= 0" not in log, phase


def test_ipv6_avoids_ipv4_dhcp(matrix_boots):
    _, config, directory, roots = matrix_boots
    if config["family"] != "ipv6":
        pytest.skip("IPv6-only contract")
    for phase in roots:
        log = (directory / phase / "cloud-init.log").read_text()
        assert "Performing a dhcp discovery on" not in log, phase


def test_guest_network_families(matrix_boots):
    client, config, directory, roots = matrix_boots
    for phase in roots:
        addresses = json.loads(
            (directory / phase / "addresses.json").read_text()
        )
        global_addresses = {
            ipaddress.ip_address(info["local"])
            for device in addresses
            for info in device["addr_info"]
            if info.get("scope") == "global"
        }
        if config["expected_ipv4"]:
            assert ipaddress.ip_address(config["expected_ipv4"]) in (
                global_addresses
            ), phase
        else:
            assert not any(a.version == 4 for a in global_addresses), phase
        expected_v6 = {
            ipaddress.ip_address(a) for a in config["expected_ipv6"]
        }
        assert expected_v6 <= global_addresses, phase
        if config["family"] == "ipv4":
            assert not any(a.version == 6 for a in global_addresses), phase
    if config["family"] != "ipv4":
        result = _save_command(
            client,
            directory,
            "outbound-ipv6.txt",
            "curl --noproxy '*' -6 --fail --silent --show-error "
            "--connect-timeout 5 --max-time 15 --retry 2 -o /dev/null "
            "-w 'local=%{local_ip} remote=%{remote_ip} http=%{http_code}\\n' "
            "https://www.cloudflare.com/",
        )
        assert result.ok, result.stdout + result.stderr


def test_final_network_and_root_io(matrix_boots):
    client, config, directory, _ = matrix_boots
    host = (
        "[fd00:c1::a9fe:a9fe]"
        if config["family"] == "ipv6"
        else "169.254.169.254"
    )
    assert client.execute(
        "curl --noproxy '*' -g --fail --silent --max-time 5 "
        "-H 'Authorization: Bearer Oracle' -o /dev/null "
        f"'http://{host}/opc/v2/instance/'"
    ).ok
    result = _save_command(
        client,
        directory,
        "final-health.txt",
        "cloud-init status --long && "
        "dd if=/dev/urandom of=/var/tmp/oracle-root-io-check "
        "bs=4096 count=16 conv=fsync && "
        "sha256sum /var/tmp/oracle-root-io-check",
    )
    assert result.ok
    # A leaked metadata route can hide broken steady-state networking.
    result = client.execute("ip -j -6 route show exact fd00:c1::a9fe:a9fe/128")
    assert result.ok
    (directory / "final-imds-route.json").write_text(result.stdout)
    baseline = json.loads(
        (directory / "image-boot" / "imds-route.json").read_text()
    )
    # Preserve a route supplied by the image; otherwise none should leak.
    keys = ("dst", "dev", "gateway", "metric", "type", "protocol")
    normalize = lambda routes: [  # noqa: E731
        {key: route[key] for key in keys if key in route} for route in routes
    ]
    assert normalize(json.loads(result.stdout)) == normalize(baseline)


def test_scoped_route_cleanup_in_isolated_namespace(matrix_boots):
    client, _, directory, _ = matrix_boots
    if not os.environ.get("OCI_MATRIX_PACKAGE"):
        pytest.skip(
            "Validates the candidate's optional metadata route feature"
        )
    result = _save_command(
        client, directory, "route-namespace.txt", ROUTE_NAMESPACE_CHECK
    )
    assert result.ok, result.stdout + result.stderr

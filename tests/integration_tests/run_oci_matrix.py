"""Run one explicitly configured OCI matrix cell with owned-resource cleanup.

Run as python -m tests.integration_tests.run_oci_matrix --help.
Requires the normal integration-test and OCI SDK dependencies.
"""

import argparse
import datetime
import hashlib
import ipaddress
import json
import os
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

import oci


def update_ingress(network, security_id, transform):
    """Preserve concurrent rules by refreshing on an ETag conflict."""
    for attempt in range(6):
        current = network.get_security_list(security_id)
        try:
            return network.update_security_list(
                security_id,
                oci.core.models.UpdateSecurityListDetails(
                    ingress_security_rules=transform(
                        current.data.ingress_security_rules
                    )
                ),
                if_match=current.headers["etag"],
            )
        except oci.exceptions.ServiceError as error:
            if error.status != 412 or attempt == 5:
                raise
            time.sleep(1)


def cleanup(compute, block, compartment, run_id, directory):
    """Delete only this run's tagged instances and recorded boot disks."""
    path = directory / "resources.json"
    state = json.loads(path.read_text()) if path.exists() else {}
    instances = oci.pagination.list_call_get_all_results(
        compute.list_instances, compartment
    ).data
    for instance in instances:
        if instance.freeform_tags.get("cloud-init-matrix") != run_id:
            continue
        item = state.setdefault(instance.id, {"boot_volumes": []})
        for attachment in compute.list_boot_volume_attachments(
            instance.availability_domain, compartment, instance_id=instance.id
        ).data:
            if attachment.boot_volume_id not in item["boot_volumes"]:
                item["boot_volumes"].append(attachment.boot_volume_id)
        path.write_text(json.dumps(state, indent=2))
        if instance.lifecycle_state not in ("TERMINATING", "TERMINATED"):
            compute.terminate_instance(instance.id, preserve_boot_volume=False)
        if instance.lifecycle_state != "TERMINATED":
            oci.wait_until(
                compute,
                compute.get_instance(instance.id),
                "lifecycle_state",
                "TERMINATED",
                max_wait_seconds=300,
                max_interval_seconds=5,
            )
    audit = {"instances": {}, "boot_volumes": {}}
    for instance_id, item in state.items():
        instance = compute.get_instance(instance_id).data
        assert instance.freeform_tags.get("cloud-init-matrix") == run_id
        assert instance.lifecycle_state == "TERMINATED"
        audit["instances"][instance_id] = instance.lifecycle_state
        for volume_id in item["boot_volumes"]:
            try:
                volume = block.get_boot_volume(volume_id).data
                if volume.lifecycle_state not in ("TERMINATING", "TERMINATED"):
                    block.delete_boot_volume(volume_id)
                if volume.lifecycle_state != "TERMINATED":
                    oci.wait_until(
                        block,
                        block.get_boot_volume(volume_id),
                        "lifecycle_state",
                        "TERMINATED",
                        max_wait_seconds=300,
                        max_interval_seconds=5,
                    )
                audit["boot_volumes"][volume_id] = "TERMINATED"
            except oci.exceptions.ServiceError as error:
                if error.status != 404:
                    raise
                audit["boot_volumes"][volume_id] = "NOT_FOUND"
    audit["images"] = {}
    audit["console_histories"] = {}
    histories = oci.pagination.list_call_get_all_results(
        compute.list_console_histories, compartment
    ).data
    for history in histories:
        if (
            history.instance_id in state
            and history.lifecycle_state != "DELETED"
        ):
            compute.delete_console_history(history.id)
            try:
                oci.wait_until(
                    compute,
                    compute.get_console_history(history.id),
                    "lifecycle_state",
                    "DELETED",
                    succeed_on_not_found=True,
                    max_wait_seconds=60,
                    max_interval_seconds=2,
                )
            except oci.exceptions.ServiceError as error:
                if error.status != 404:
                    raise
            audit["console_histories"][history.id] = "DELETED"
    image_file = directory / "images.json"
    images = json.loads(image_file.read_text()) if image_file.exists() else {}
    for image in oci.pagination.list_call_get_all_results(
        compute.list_images, compartment
    ).data:
        if image.freeform_tags.get("cloud-init-matrix") == run_id:
            images[image.id] = True
    for image_id in images:
        try:
            image = compute.get_image(image_id).data
            assert image.freeform_tags.get("cloud-init-matrix") == run_id
            if image.lifecycle_state != "DELETED":
                compute.delete_image(image_id)
                oci.wait_until(
                    compute,
                    compute.get_image(image_id),
                    "lifecycle_state",
                    "DELETED",
                    succeed_on_not_found=True,
                    max_wait_seconds=300,
                    max_interval_seconds=5,
                )
            audit["images"][image_id] = "DELETED"
        except oci.exceptions.ServiceError as error:
            if error.status != 404:
                raise
            audit["images"][image_id] = "NOT_FOUND"
    (directory / "cleanup.json").write_text(json.dumps(audit, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--package", type=Path)
    parser.add_argument(
        "--fresh-image",
        action="store_true",
        help="Use standard framework image preparation before the tested boot",
    )
    parser.add_argument("--oci-profile", default="DEFAULT")
    parser.add_argument("--oci-config", default="~/.oci/config")
    parser.add_argument("--pycloudlib-config", required=True, type=Path)
    args = parser.parse_args()
    config = json.loads(args.config.read_text())
    if args.fresh_image:
        assert args.package and config.get(
            "staging_subnet_id"
        ), "Fresh-image mode requires --package and staging_subnet_id"
    run_id = (
        "oci-matrix-"
        + datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y%m%dT%H%M%SZ-"
        )
        + uuid.uuid4().hex[:8]
    )
    directory = args.output.resolve() / run_id
    directory.mkdir(parents=True)
    auth = oci.config.from_file(
        str(Path(args.oci_config).expanduser()), args.oci_profile
    )
    assert config["compartment_id"] != auth["tenancy"]
    compute = oci.core.ComputeClient(
        auth, retry_strategy=oci.retry.DEFAULT_RETRY_STRATEGY
    )
    block = oci.core.BlockstorageClient(
        auth, retry_strategy=oci.retry.DEFAULT_RETRY_STRATEGY
    )
    network = oci.core.VirtualNetworkClient(
        auth, retry_strategy=oci.retry.DEFAULT_RETRY_STRATEGY
    )
    env = dict(os.environ)
    env.update(
        {
            "CLOUD_INIT_OCI_MATRIX_CONFIG": str(args.config.resolve()),
            "OCI_MATRIX_RUN_DIR": str(directory),
            "OCI_MATRIX_EVIDENCE": str(directory / "evidence"),
            "PYCLOUDLIB_CONFIG": str(args.pycloudlib_config.resolve()),
            "CLOUD_INIT_PLATFORM": "oci",
            "CLOUD_INIT_INSTANCE_TYPE": config["shape"],
            "CLOUD_INIT_OS_IMAGE": config["image"],
            "CLOUD_INIT_CLOUD_INIT_SOURCE": "NONE",
            "CLOUD_INIT_KEEP_INSTANCE": "False",
            "CLOUD_INIT_KEEP_IMAGE": "False",
            "CLOUD_INIT_COLLECT_LOGS": "ALWAYS",
            "CLOUD_INIT_LOCAL_LOG_PATH": str(directory / "collect-logs"),
        }
    )
    env.pop("OCI_MATRIX_PACKAGE", None)
    env.pop("OCI_MATRIX_FRESH_IMAGE", None)
    result = {"run_id": run_id, "requested": config, "pytest_exit_code": None}
    if args.package:
        env["OCI_MATRIX_PACKAGE"] = str(args.package.resolve())
        result["package_sha256"] = hashlib.sha256(
            args.package.read_bytes()
        ).hexdigest()
    result["installation_mode"] = (
        "candidate-image"
        if args.fresh_image
        else "staged-package" if args.package else "stock-image"
    )
    if args.fresh_image:
        env["OCI_MATRIX_FRESH_IMAGE"] = "1"
        env["CLOUD_INIT_CLOUD_INIT_SOURCE"] = str(args.package.resolve())
    result["source_commit"] = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], text=True
    ).strip()
    result["working_tree"] = subprocess.check_output(
        ["git", "status", "--porcelain"], text=True
    )
    security_id = config.get("security_list_id")
    rule_added = False
    try:
        if security_id:
            ipv6 = config["family"] == "ipv6"
            address = subprocess.check_output(
                [
                    "curl",
                    "--ipv6" if ipv6 else "--ipv4",
                    "--noproxy",
                    "*",
                    "-fsS",
                    "--max-time",
                    "15",
                    "https://api64.ipify.org",
                ],
                text=True,
            ).strip()
            assert ipaddress.ip_address(address).version == (6 if ipv6 else 4)
            source = address + ("/128" if ipv6 else "/32")
            rule = oci.core.models.IngressSecurityRule(
                protocol="6",
                source=source,
                source_type="CIDR_BLOCK",
                description=run_id,
                tcp_options=oci.core.models.TcpOptions(
                    destination_port_range=oci.core.models.PortRange(
                        min=22, max=22
                    )
                ),
            )
            update_ingress(network, security_id, lambda rules: [*rules, rule])
            rule_added = True
        with (directory / "pytest.log").open("w") as handle:
            process = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pytest",
                    "-p",
                    "tests.integration_tests.oci_matrix_plugin",
                    "-vv",
                    "--log-cli-level=INFO",
                    "--timeout=1200",
                    "--junitxml=" + str(directory / "junit.xml"),
                    "tests/integration_tests/datasources/test_oracle_boot_matrix.py",
                ],
                env=env,
                stdout=handle,
                stderr=subprocess.STDOUT,
                timeout=1800,
                check=False,
            )
            result["pytest_exit_code"] = process.returncode
        junit = ET.parse(directory / "junit.xml")
        cases = list(junit.iter("testcase"))
        result["tests"] = {
            "total": len(cases),
            "skipped": sum(c.find("skipped") is not None for c in cases),
            "failed": sum(c.find("failure") is not None for c in cases),
            "errors": sum(c.find("error") is not None for c in cases),
        }
        result["tests"]["passed"] = (
            result["tests"]["total"]
            - result["tests"]["skipped"]
            - result["tests"]["failed"]
            - result["tests"]["errors"]
        )
        if not result["tests"]["passed"]:
            result["pytest_exit_code"] = result["pytest_exit_code"] or 1
        rejection = directory / "launch-rejection.json"
        if rejection.exists():
            result["launch_rejection"] = json.loads(rejection.read_text())
    except Exception as error:  # pylint: disable=broad-except
        result["runner_error"] = repr(error)
    finally:
        try:
            cleanup(
                compute, block, config["compartment_id"], run_id, directory
            )
            result["cleanup"] = "passed"
        except Exception as error:  # pylint: disable=broad-except
            result["cleanup"] = repr(error)
        try:
            if rule_added:
                update_ingress(
                    network,
                    security_id,
                    lambda rules: [
                        r for r in rules if r.description != run_id
                    ],
                )
            result["ssh_rule_cleanup"] = "passed"
        except Exception as error:  # pylint: disable=broad-except
            result["ssh_rule_cleanup"] = repr(error)
        result["finished_at"] = datetime.datetime.now(
            datetime.timezone.utc
        ).isoformat()
        (directory / "result.json").write_text(json.dumps(result, indent=2))
        print(json.dumps(result, indent=2), flush=True)
    return (
        0
        if (
            result["pytest_exit_code"] == 0
            and result["cleanup"] == "passed"
            and result["ssh_rule_cleanup"] == "passed"
        )
        else 1
    )


if __name__ == "__main__":
    sys.exit(main())

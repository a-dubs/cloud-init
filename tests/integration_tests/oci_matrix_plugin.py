"""Record and scope OCI resources for the opt-in matrix runner."""

import hashlib
import json
import os
import shlex
import threading
from pathlib import Path


def pytest_configure():
    """Tag launches and record disk identity before pytest teardown."""
    import oci
    from pycloudlib import OCI

    directory = Path(os.environ["OCI_MATRIX_RUN_DIR"])
    config = json.loads(
        Path(os.environ["CLOUD_INIT_OCI_MATRIX_CONFIG"]).read_text()
    )
    run_id = directory.name
    lock = threading.Lock()
    original_launch = oci.core.ComputeClient.launch_instance
    original_terminate = oci.core.ComputeClient.terminate_instance
    original_create_image = oci.core.ComputeClient.create_image
    original_cloud_launch = OCI.launch
    original_snapshot = OCI.snapshot

    def record(client, instance):
        with lock:
            _record(client, instance)

    def _record(client, instance):
        path = directory / "resources.json"
        state = json.loads(path.read_text()) if path.exists() else {}
        item = state.setdefault(instance.id, {"boot_volumes": []})
        item["availability_domain"] = instance.availability_domain
        for attachment in client.list_boot_volume_attachments(
            instance.availability_domain,
            config["compartment_id"],
            instance_id=instance.id,
        ).data:
            if attachment.boot_volume_id not in item["boot_volumes"]:
                item["boot_volumes"].append(attachment.boot_volume_id)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(state, indent=2))
        temporary.replace(path)

    def launch(client, details, **kwargs):
        assert details.compartment_id == config["compartment_id"]
        details.freeform_tags = {
            **(details.freeform_tags or {}),
            "cloud-init-matrix": run_id,
        }
        try:
            response = original_launch(client, details, **kwargs)
        except oci.exceptions.ServiceError as error:
            (directory / "launch-rejection.json").write_text(
                json.dumps(
                    {
                        "status": error.status,
                        "code": error.code,
                        "message": error.message,
                        "opc_request_id": error.headers.get("opc-request-id"),
                        "launch_options": oci.util.to_dict(
                            details.launch_options
                        ),
                        "shape": details.shape,
                    },
                    indent=2,
                )
            )
            raise
        record(client, response.data)
        return response

    def terminate(client, instance_id, **kwargs):
        instance = client.get_instance(instance_id).data
        assert instance.freeform_tags.get("cloud-init-matrix") == run_id
        record(client, instance)
        kwargs["preserve_boot_volume"] = False
        return original_terminate(client, instance_id, **kwargs)

    def cloud_launch(cloud, *args, **kwargs):
        if (
            os.environ.get("OCI_MATRIX_FRESH_IMAGE") == "1"
            and "launch_options" not in kwargs
        ):
            kwargs["subnet_id"] = config["staging_subnet_id"]
            kwargs["instance_type"] = config.get(
                "staging_shape", "VM.Standard.E4.Flex"
            )
            kwargs["launch_options"] = oci.core.models.LaunchOptions(
                boot_volume_type="PARAVIRTUALIZED",
                network_type="PARAVIRTUALIZED",
            )
            kwargs["shape_config"] = (
                oci.core.models.LaunchInstanceShapeConfigDetails(
                    **config.get(
                        "staging_shape_config",
                        {"ocpus": 1, "memory_in_gbs": 2},
                    )
                )
            )
        return original_cloud_launch(cloud, *args, **kwargs)

    def snapshot(cloud, instance, *args, **kwargs):
        from tests.integration_tests.datasources import (
            test_oracle_boot_matrix as matrix,
        )

        root = matrix._capture(instance, directory, "staging-guest")
        matrix._assert_transport(root, {"boot_volume_type": "PARAVIRTUALIZED"})
        package = Path(os.environ["OCI_MATRIX_PACKAGE"])
        remote = shlex.quote("/var/tmp/" + package.name)
        proof = instance.execute(
            f"sha256sum {remote}; "
            f"name=$(dpkg-deb -f {remote} Package); "
            f"expected=$(dpkg-deb -f {remote} Version); "
            "actual=$(dpkg-query -W -f='${Version}' \"$name\"); "
            "printf 'package=%s expected=%s installed=%s\\n' "
            '"$name" "$expected" "$actual"; '
            'test "$expected" = "$actual"',
            use_sudo=True,
        )
        (directory / "staging-installed-package.txt").write_text(
            proof.stdout + proof.stderr
        )
        assert proof.ok
        assert hashlib.sha256(package.read_bytes()).hexdigest() in proof.stdout
        # Remove staging network state only after verifying a local/PV root.
        # No initramfs module omission or rebuild is performed here.
        clean = instance.execute(
            "cloud-init clean --logs --configs network --machine-id",
            use_sudo=True,
        )
        (directory / "staging-clean.txt").write_text(
            clean.stdout + clean.stderr
        )
        assert clean.ok, clean.stderr
        return original_snapshot(cloud, instance, *args, **kwargs)

    def create_image(client, details, **kwargs):
        assert details.compartment_id == config["compartment_id"]
        source = client.get_instance(details.instance_id).data
        assert source.freeform_tags.get("cloud-init-matrix") == run_id
        details.freeform_tags = {
            **(details.freeform_tags or {}),
            "cloud-init-matrix": run_id,
        }
        response = original_create_image(client, details, **kwargs)
        with lock:
            path = directory / "images.json"
            images = json.loads(path.read_text()) if path.exists() else {}
            images[response.data.id] = {"source_instance": details.instance_id}
            path.write_text(json.dumps(images, indent=2))
        return response

    oci.core.ComputeClient.launch_instance = launch
    oci.core.ComputeClient.terminate_instance = terminate
    oci.core.ComputeClient.create_image = create_image
    if os.environ.get("OCI_MATRIX_FRESH_IMAGE") == "1":
        OCI.launch = cloud_launch
        OCI.snapshot = snapshot

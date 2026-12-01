Oracle boot transport and network matrix
========================================

These opt-in integration tests launch real, billable OCI resources. They use
the standard pytest/pycloudlib integration framework. Each invocation tests one
image, shape, subnet family, boot-volume transport and NIC type. The runner
tags resources, records their identities, collects evidence and cleans up its
owned instances and boot volumes. It does not create or remove your
compartment/VCN.

Prerequisites
-------------

Install the normal integration-test dependencies including pycloudlib and the
OCI SDK. Configure OCI authentication and a pycloudlib OCI configuration with
the same profile, region, compartment, availability domain and SSH key pair.
See :ref:`integration_tests` for the general test framework documentation. On
macOS, put GNU getopt ahead of BSD getopt in PATH for pycloudlib's shell
command quoting. The machine running pytest must reach the guest's SSH address;
true IPv6-only guests require working outbound IPv6 or an appropriate runner.

Provide existing IPv4-only, true IPv6-only and dual-stack subnets with working
routing/security, compatible images, permissions and shape quota. A dual-stack
subnet with IPv4 disabled inside the guest does not represent an IPv6-only
cell. Use a dedicated test compartment rather than your tenancy root. Do not
commit private keys or authentication configuration.

Configuration
-------------

Create a JSON file for each cell, for example::

    {
      "compartment_id": "ocid1.compartment...",
      "subnet_id": "ocid1.subnet...",
      "security_list_id": "ocid1.securitylist...",
      "image": "ocid1.image...::ubuntu::noble::24.04",
      "shape": "VM.Standard.E4.Flex",
      "shape_config": {"ocpus": 1, "memory_in_gbs": 2},
      "family": "ipv6",
      "boot_volume_type": "ISCSI",
      "network_type": "VFIO"
    }

``family`` is ``ipv4``, ``ipv6`` or ``dual``. For PV cells select
``PARAVIRTUALIZED`` for both transport and network type. For native VM coverage
select ``ISCSI`` and ``VFIO`` on a compatible x86 image/shape. The image's
``NATIVE`` label alone does not establish the boot-volume transport. The tests
check the returned OCI options and actual root-device ancestry/iSCSI session.
For bare-metal shapes omit ``shape_config`` and validate supported options
first; a successful VM test does not prove bare-metal firmware/driver
compatibility.

``security_list_id`` is optional. If supplied, the runner temporarily allows
SSH from its observed public IPv4 /32 or IPv6 /128, then removes that exact
rule. The runner does not change egress, internet gateways or route tables.
Without this field, supply SSH reachability yourself. Run cells sequentially
when sharing infrastructure and keep a separate output directory per
invocation.

Run from the repository root::

    python -m tests.integration_tests.run_oci_matrix \
      --config /path/to/cell.json \
      --output /path/to/evidence \
      --oci-profile YOUR_PROFILE \
      --pycloudlib-config /path/to/pycloudlib.toml \
      --package /path/to/cloud-init-base_candidate_all.deb

Omit ``--package`` for a stock-image red run. A stock image may pass some
contracts; failures are deliberately not xfailed. Non-IPv6 cells skip the
IPv6-only DHCP assertion, not the transport, metadata or health assertions. Run
Noble and Resolute, each with all three families and both VM configurations:
twelve logical cells. Pin image OCIDs and record architecture/flavor so that
changes in image selection cannot silently alter the comparison.

For genuine candidate-image first boot, add ``--fresh-image`` and provide
``staging_subnet_id`` (a reachable IPv4 subnet) in the cell JSON. The runner
uses the framework's existing package-install/snapshot flow on a verified PV
staging guest, removes its generated networking and cloud-init identity, then
launches the requested target configuration from that image. It records staging
package verification and image identities and deletes owned custom images.
``staging_shape`` defaults to ``VM.Standard.E4.Flex`` with one OCPU/two GB;
choose an architecture-compatible staging shape when using other images. No
diagnostic initramfs module omission/rebuild is applied. Candidate-image mode
adds initial-boot assertions to the reboot and stop/start checks. It creates
additional billable staging resources and may take longer.

The tests are also ordinary pytest tests. A developer managing their own scoped
resource cleanup can set ``CLOUD_INIT_PLATFORM=oci``,
``CLOUD_INIT_INSTANCE_TYPE``, ``CLOUD_INIT_OS_IMAGE``,
``CLOUD_INIT_CLOUD_INIT_SOURCE=NONE``, ``CLOUD_INIT_OCI_MATRIX_CONFIG``,
``OCI_MATRIX_EVIDENCE`` and optionally ``OCI_MATRIX_PACKAGE``, then run
``tests/integration_tests/datasources/test_oracle_boot_matrix.py``. The
supplied runner is recommended because it adds tagging, an ownership ledger,
disk cleanup verification, temporary SSH rules and JUnit output.

What the tests prove
--------------------

The fixture records the untouched stock boot before installing an optional DEB.
It verifies the uploaded package hash and installed version, clears cloud-init
state, reboots, then repeats after a graceful stop/start. It preserves
generated network configuration on remote root: blindly deleting it can
disconnect the root disk. Separate existing IPv6 PV tests exercise deletion of
generated network configuration to expose early discovery failures.

Separate assertions cover actual root transport after both boots, local-stage
Oracle metadata discovery, absence of IPv4 DHCP attempts on IPv6-only guests,
working steady-state IMDS, root filesystem writes and temporary route cleanup.
For iSCSI root, the session tied to the root's block-device ancestry must use
169.254.0.2 on IPv4/dual or fd00:c1::a9fe:205 on IPv6-only. An unrelated
attached iSCSI data disk cannot satisfy that assertion. Captured iBFT flags
additionally show whether the boot exercised cloud-init's firmware-based
critical-network classification. Inspect them before claiming that specific
branch was covered.

A staged package installation proves subsequent candidate boots. It cannot
prove the candidate's first boot on an image that fails before SSH/root mount.
For that claim, prepare a candidate-bearing image from a reachable staging
guest or an owned offline-volume workflow and run it as the selected image. A
systemd snapshot before cloud-init-local still runs after mounting root;
pre-root failures require serial console/initramfs evidence.

Evidence and cleanup
--------------------

Each timestamped output directory contains the request, Git revision/worktree
status, package hash, pytest log, JUnit results, per-boot cloud-init logs,
versions/initrd contents, kernel journal, network configuration, actual root
ancestry, iSCSI sessions, iBFT flags, serial console, resource ledger and
cleanup audit. Preserve failed runs as well as successful runs. A runner exit
of zero requires both pytest success and successful resource/SSH-rule cleanup.

Raw guest/API logs can contain tenancy identifiers, network addresses, public
SSH keys and instance user-data. Keep originals privately; prepare a separately
redacted copy for sharing. Do not replace originals with edited evidence. If a
process is killed or cleanup fails, use the recorded resource IDs and run tags
to recover and clean only those resources. Never sweep unrelated resources in a
shared tenancy. Quota exhaustion, unavailable capacity and a configuration
rejected before launch are infrastructure failures, not reproduced guest bugs.

Observed service limitation
---------------------------

On 2026-12-01, Ashburn E4.Flex requests for Ubuntu24.04 and26.04 IPv6-only
primary VNICs with ISCSI boot and VFIO networking were rejected before VM
creation with ``ISCSI boot volume is not supported for Single stack Ipv6 only
instances.`` Treat this as a platform restriction for that request, not a
cloud-init red case or a passing/skipped guest test. Image capability flags do
not guarantee support for every cross-product of image, shape, subnet and
attachment options. Preserve the OCI error/request ID and recheck support
before future runs. IPv6-only PV VMs and dual-stack iSCSI-root VMs remain
distinct, useful validation targets.

Oracle's `image capabilities documentation`_ explicitly excludes iSCSI
boot/remote data attachments on IPv6-only customer VMs. The `compute shapes
documentation`_ excludes IPv6-only primary subnets on bare metal. Thus the
requested twelve-cell VM matrix currently has ten launchable cells and two
service-rejected cells. Do not report the rejected cells as guest regression
failures or successful coverage. Dual-stack iSCSI uses IPv4 storage transport
and is a distinct case. Bare-metal final verification can cover IPv4/dual
primary networking; an IPv6-only secondary VNIC is not equivalent to an
IPv6-only root boot.

The guest-family assertion requires the OCI-assigned addresses inside the guest
and a successful outbound IPv6 HTTPS request on IPv6/dual cells. That opt-in
check requires DNS and IPv6 egress to www.cloudflare.com. Transient network
errors are recorded as failures, not silently counted as coverage.

Probe budget and route ownership
--------------------------------

Oracle uses one-second request timeouts in the speculative IPv6 connectivity
check after link setup. The parallel URL check includes staggered starts, so
this is not a one-second wall-clock deadline. Normal metadata retrieval retains
its configured retry budget. IPv4-only PV boots can still incur link-local
address readiness and this bounded probe; record the measured overhead
alongside the IPv6 gains. If IPv4 DHCP succeeds, retire the owned failed IPv6
probe route before normal metadata retrieval. If IPv4 setup fails, keep the
IPv6 path available for subsequent metadata recovery.

The candidate route uses an explicit metric and protocol for matching cleanup.
A separate matrix assertion runs the real installed EphemeralIPv6Network inside
``unshare --net`` on the disposable guest. It verifies preservation of existing
same-prefix/device routes with different metrics and a replacement owned by a
different protocol. The guest needs root network-namespace and network-admin
capabilities, normally available through its integration-test sudo access.
Actual address and route operations use the isolated kernel namespace; the
parent guest's iSCSI networking remains outside it. Only the operstate sysfs
read is substituted because sysfs is mounted in the parent namespace. This
checks real Linux route deletion semantics rather than only mocked commands. An
exact-identical concurrent replacement remains indistinguishable by route
attributes and is not claimed to be covered.

.. _image capabilities documentation:
   https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/configuringimagecapabilities.htm

.. _compute shapes documentation:
   https://docs.oracle.com/en-us/iaas/Content/Compute/References/computeshapes.htm

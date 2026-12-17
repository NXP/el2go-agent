# List of changes

This file briefly describes the list of changes and bug fixes for each
EdgeLock 2GO Agent (RTP/OTA/FWUAL libraries) release.

## List of releases

1. [Release 7.1.0](#release-710)
2. [Release 7.0.0](#release-700)

## Release 7.1.0

### 1. FWUAL library
* New backend for the RW61x ROM dual-image boot: firmware updates without
  a second-stage bootloader on boards without TF-M and MCUboot. The boot
  ROM selects one of two image areas; supported update packages are
  master boot images, SB3 containers and SB3 containers with IPED
  (encrypted images).
* New API to query the image area an update is written to.
* The FWUAL backend is now selected through a configuration choice;
  existing MCUboot configurations are unchanged.
* Images of size 0 are rejected when an update is prepared.

### 2. OTA agents and samples
* The OTA agents report the target image area to the EdgeLock 2GO
  server, which delivers the matching update package.
* New ROM dual-image boot variants of the OTA Agent Core and Advanced
  samples for FRDM-RW612 and RD-RW612-BGA.

### 3. Common
* Signing with nxpimage for RW61x boards without TF-M.
* Incremental SHA-256 hashing in net_crypto.
* Automatic PEM to DER conversion when certificates are stored in ITS.

### 4. Applications
* CSR application: optional storage of the certificate in ITS for use by
  the OTA agents.
* Import Blob application: ITS settings aligned with the other
  applications sharing the ITS partition.

### 5. Documentation and tests
* New documentation of the ROM dual-image boot backend; OTA guide and
  sample READMEs updated.
* Unit and component tests for the ROM dual-image boot backend.

## Release 7.0.0

### 1. RTP library
* Major redesign of the RTP library, migrating from release 6.5.x.
  Supported platforms are MPUs under the Linux operating system and
  MCUs under the Zephyr operating system.
* Introduced a new, redesigned public API; the library was also
  renamed as part of this redesign.
* All applications in this repository were migrated to the new API.

#### ⚠ Breaking changes

* This release is **not backward compatible** with release 6.5.x or
  earlier. The public API, library name and build/configuration options
  have all changed; applications built against previous releases must
  be ported to the new API before upgrading.

### 2. OTA library
* Initial version of the EdgeLock 2GO OTA (Over-the-Air) library. It has
  support for MCUs under the Zephyr operating system.

### 3. FWUAL library
* Initial version of the Firmware Update Abstraction Layer (FWUAL)
  library. It has support for MCUs under the Zephyr operating system.

### 4. Common
* Initial version of the shared infrastructure used by the RTP, OTA and
  FWUAL libraries (status codes, OSAL, net_crypto, platform and keystore
  abstractions, datastore abstraction, protobuf support).

### 5. Tests
* Initial unit and component test suites for the RTP and OTA libraries.

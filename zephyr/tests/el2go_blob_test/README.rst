..
    Copyright 2024-2026 NXP

    SPDX-License-Identifier: Apache-2.0

.. _el2go_blob_test:

EL2GO Blob Test
###############

Overview
********

This is a test suite which imports and validates EL2GO blobs and their usage with PSA.
You will first need to replace the placeholder blobs with real ones from EL2GO.

The application is based on the Trusted Firmware-M (TF-M) project which allows the execution in a Trusted Execution Environment.
The example is split in two parts: TF-M core and RootOfTrust services are runnig in Secure Processing Environment (SPE),
while the application itself is running in Non-secure Processing Environment (NSPE).

The example supports both BL2 enabled and BL2 disabled bootloader modes. More information can be found in the BL2‑related section below
or in the TF-M documentation at the following link (https://trustedfirmware-m.readthedocs.io/en/latest/design_docs/booting/tfm_secure_boot.html).

The source code for this application can be found at:
:zephyr_file:`modules/lib/nxp_iot_agent/tests/el2go_blob_test`.

Requirements
************

- FRDM-RW612 or RD-RW612-BGA board
- USB-C (FRDM-RW612) or Micro-USB (RD-RW612-BGA) cable
- Personal Computer

Prerequisites
*************

- Any serial communicator
- EdgeLock 2GO blobs for your board

Prepare the Tests
*****************

1.  Obtain a RTP JSON file from EdgeLock 2GO containing the desired blobs for your board.

    ATTENTION: Make sure the lifecycle and RKTH of your blobs match the one of the board.

2.  Run the file trough the preprocessor:
    :zephyr_file:`modules/lib/nxp_iot_agent/tests/el2go_blob_test/scripts/el2go_blob_test_pre.py` [RTP_JSON_PATH]

    Optionally, it is possible to automate this before the build by setting:
     ``CONFIG_RTP_JSON="YOUR_PATH"``
    in the prj.conf file. It first takes the Python executable from the virtual environment, if one is present.
    Furthermore, this value can be set as environment variable, but the value in prj.conf has
    most precedence. Set as environment variable using same name CONFIG_RTP_JSON.

    NOTE: Python >= 3.10 with packages from :zephyr_file:`modules/lib/nxp_iot_agent/tests/el2go_blob_test/scripts/requirements.txt` required

3.  [Optional] In order to maximize the TF-M ITS performance, the maximum supported blob size is set to 2908 bytes. In case
    you want to support bigger blobs (8K is the maximum size supported by PSA), you need to change the following three variables:

    in :zephyr_file:`modules/tee/tf-m/trusted-firmware-m/platform/ext/target/nxp/<board>/config_tfm_target.h`
    ``#define CRYPTO_ENGINE_BUF_SIZE 0x8000``
    ``#define ITS_MAX_ASSET_SIZE     3 * 0xC00``

    in :zephyr_file:`modules/tee/tf-m/trusted-firmware-m/platform/ext/target/nxp/<board>/partition/flash_layout.h`
    ``#define TFM_HAL_ITS_SECTORS_PER_BLOCK (3)``

    Afterwards, you can set ``CONFIG_LARGE_BLOBS_ENABLED=y`` in proj.conf.

4.  [Optional] EdgeLock 2GO applications support two boot modes:
    - BL2 enabled (default): The ROM bootloader first jumps to the BL2 image, which authenticates the signed SPE and NSPE images
    - BL2 disabled: The ROM bootloader jumps directly to the SPE image

    To select the BL2 disabled mode, additional configuration options must be passed to the command line when building the application:
    - CONFIG_TFM_BL2: Indicates whether the BL2 build is enabled or disabled; should be set to 'n'
    - CONFIG_FLASH_BASE_ADDRESS: Must point to the address where the NSPE starts. For BL2 disabled, this should be set to 0x080A0000
    - DTC_OVERLAY_FILE: Should point to the board-specific overlay file provided in the nxp_iot_agent repository
    For example for the rd_rw612_bga board, use the following arguments:
    -DCONFIG_TFM_BL2=n -DCONFIG_FLASH_BASE_ADDRESS=0x080A0000 -DDTC_OVERLAY_FILE="$ZephryRootDir$/modules/lib/nxp_iot_agent/zephyr/tests/el2go_blob_test/boards/rd_rw612_bga_rw612_ns.overlay".
    
5.  To properly derive die-individual encryption and authentication keys used for provisioning of EdgeLock 2GO Secure Objects,
    the secure boot mode should be enabled and the hash of the OEM FW Authentication key (RKTH) loaded in the One Time Programming (OTP) fuses
    of the device. The enablement of secure boot requires the application image downloaded to the chip to be signed with the OEM FW Authentication key.
    Additionaly, if the example is supposed to run in the OEM CLOSED life cycle (typical for production SW),
    the image needs to be encrypted with the OEM FW encryption key and loaded as an Secure Binary container (SB3.1).
    Details on how to enable secure boot, sign and encrypt the image, deal with different lifecycles are included
    in the Application note AN13813 "Secure boot on RW61x", downloadable from
    https://www.nxp.com/products/wireless-connectivity/wi-fi-plus-bluetooth-plus-802-15-4/wireless-mcu-with-integrated-tri-radio-1x1-wi-fi-6-plus-bluetooth-low-energy-5-3-802-15-4:RW612
    in the "Secure Files" section.

    Zephyr build process supports automated signing and merging of images which will allow the example to run on secure boot enabled sample
    in OEM OPEN lifecycle; encryption and SB3.1 container creation are not covered. As already described in the introduction,
    the example is split in SPE and NSPE images, for this reason some extra steps needs to be done to create the image which can run on the device:
    1. The bootheader needs to be removed from the SPE image
    2. The resulting image from first step has to be merged with the NSPE image
    3. The resulting image from step 2 must be signed with the OEM FW authentication key
    The automated signing and merging process requires SPSDK to be installed and configured on the host PC (SPSDK documentation:
    https://spsdk.readthedocs.io/en/1.6.1/usage/installation.html). After the SPSDK is successfully installed and the path to its executable correctly set
    under the PATH environmental variable, some configuration variables needs to be set for automated signing and merging enablement:
    - CONFIG_EL2GO_SIGN_USING_NXPIMAGE: should be enabled (set to y), it will enable automated signing and merging
    - CONFIG_EL2GO_PRIVATE_KEY: this should include the path to the PEM file including the OEM FW authentication key
    - CONFIG_EL2GO_CERT_BLOCK: this should include the path to YAML file which in turns points to the corresponding OEM FW authentication key certificate PEM files.
      The YAML file can be created using SPSDK command described under: https://spsdk.readthedocs.io/en/latest/apps/nxpimage.html#nxpimage-cert-block-get-template.
      From the created template all the fields can be deleted, except:
      - family: leave the value defined in template
      - useIsk: should be set to false
      - rootCertificateXFile: 4 variables with X ranging from 0 to 3 which should include path to the 4 PEM certificates corresponding OEM FW authentication key
      - mainRootCertId: index (0 to 3) of the root certificate that matches the key in CONFIG_EL2GO_PRIVATE_KEY
      - containerOutputFile: path where nxpimage writes the binary certificate block (required by SPSDK 3.x)
    For more details about the keys/certificates described in the readme, always refer to the Application Note AN13813 "Secure boot on RW61x"
    There are 2 ways to define the variables and allow Zephyr build command to automatically merge and sign the image:
    1. In prj.conf file:
    ``CONFIG_EL2GO_SIGN_USING_NXPIMAGE=y``
    ``CONFIG_EL2GO_PRIVATE_KEY="PATH_TO_YOUR_KEY_PEM_FILE"``
    ``CONFIG_EL2GO_CERT_BLOCK="PATH_TO_YOUR_CERTIFICATE_YML_FILE"``
    2. If not set in prj.conf file, then set as environment variable using the same names:
       CONFIG_EL2GO_PRIVATE_KEY,CONFIG_EL2GO_CERT_BLOCK,CONFIG_EL2GO_SIGN_USING_NXPIMAGE.
       Please set them to same value as you would in prj.conf file.
    In case both are set, the variables in the prj.conf will take precedence.

    The automated image signing process supports both BL2 enabled and BL2 disabled modes.
    When BL2 is enabled, the signature is calculated and appended by the SPSDK image tool to the merged image, which includes the BL2, SPE, and NSPE images.
    When BL2 is disabled, only the SPE and NSPE images are merged before the signature is computed and appended.

6.  Build the application.

7.  Connect the USB-C (FRDM-RW612) or Micro-USB (RD-RW612-BGA) cable to the PC host and the MCU-Link USB port
    (J10 [FRDM-RW612] or J7 [RD-RW612-BGA]) on the board.

8.  Open a serial terminal with the following settings:
    - 115200 baud rate
    - 8 data bits
    - No parity
    - One stop bit
    - No flow control

9.  Flash the application to the board: as explained in the section 4, in typical production use case the example is encrypted
    in a SB3.1 container. Follow the Application note AN13813 "Secure boot on RW61x" to check how to dowload the container to the device.

    In case the example is running on a device in OEM OPEN lifecycle the merged and signed image can be downloaded west flash command through JLink.
    An alterantive is the usage of the SPSDK blhost application which is decoumented under https://spsdk.readthedocs.io/en/stable/examples/blhost/blhost.html.

10.  [Optional] If you capure the console output of the test application, you can feed it into the postprocessor to recieve the results in the JUnit format:
    :zephyr_file:`modules/lib/nxp_iot_agent/tests/el2go_blob_test/scripts/el2go_blob_test_post.py` [CONSOLE_OUTPUT_PATH] [JUNIT_OUT_PATH]

Building, Flashing and Running
******************************

.. zephyr-app-commands::
   :zephyr-app: modules/lib/nxp_iot_agent/zephyr/tests/el2go_blob_test
   :board: <board>
   :goals: build flash
   :compact:

Test Output
===========

.. code-block:: console

    [WRN] This device was provisioned with dummy keys. This device is NOT SECURE
    [Sec Thread] Secure image initializing!
    Booting TF-M v1.8.0
    [INF][Crypto] Provisioning entropy seed... complete.
    *** Booting Zephyr OS build zephyr-v3.5.0-5365-g9d2cefa7fd2f ***

    #### Start EL2GO blob tests ####
    Running test suite INTERNAL (EL2GO_BLOB_TEST_INTERNAL_10XX)
    > Executing test EL2GO_BLOB_TEST_INTERNAL_1000
      Description: 'Internal AES128 CIPHER CTR'
      Placeholder blob
      Test EL2GO_BLOB_TEST_INTERNAL_1000 - SKIPPED
    [...]
    > Executing test EL2GO_BLOB_TEST_INTERNAL_1031
      Description: 'Internal HMAC256 KDF HKDFSHA256'
      Placeholder blob
      Test EL2GO_BLOB_TEST_INTERNAL_1031 - SKIPPED
    15 of 15 SKIPPED
    Test suite INTERNAL (EL2GO_BLOB_TEST_INTERNAL_10XX) - PASSED
    Running test suite EXTERNAL (EL2GO_BLOB_TEST_EXTERNAL_2XXX)
    > Executing test EL2GO_BLOB_TEST_EXTERNAL_2000
      Description: 'External BIN1B EXPORT NONE'
      Placeholder blob
      Test EL2GO_BLOB_TEST_EXTERNAL_2000 - SKIPPED
    [...]
    > Executing test EL2GO_BLOB_TEST_EXTERNAL_219D
      Description: 'External RSA4096 NONE NONE'
      Placeholder blob
      Test EL2GO_BLOB_TEST_EXTERNAL_219D - SKIPPED
    190 of 190 SKIPPED
    Test suite EXTERNAL (EL2GO_BLOB_TEST_EXTERNAL_2XXX) - PASSED

    #### Summary ####
    Test suite INTERNAL (EL2GO_BLOB_TEST_INTERNAL_10XX) - PASSED
    Test suite EXTERNAL (EL2GO_BLOB_TEST_EXTERNAL_2XXX) - PASSED

    #### EL2GO blob tests finished ####

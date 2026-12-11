# Copyright 2026 NXP
# SPDX-License-Identifier: Apache-2.0

# Post-build script (cmake -P): signs a Zephyr image that carries the RW61x
# boot header (boards without TF-M, or the MCUboot image) as a master boot
# image (MBI).
#
# The boot header (up to the image vector table) is cut off, the rest is
# signed with 'nxpimage mbi export' and the header is put back in front.
#
# Inputs:
#   INPUT_BIN        unsigned image, overwritten with the signed image
#   MBI_BIN          output: signed MBI without the boot header
#   WORK_DIR         directory for intermediate files
#   HEADER_SIZE      size of the boot header (image vector table offset)
#   EXEC_ADDRESS     execution address of the MBI
#   CONFIG_EL2GO_PRIVATE_KEY, CONFIG_EL2GO_CERT_BLOCK  key and cert block

function(sign_plain)
    message(STATUS "Sign image with boot header as MBI")
    file(MAKE_DIRECTORY ${WORK_DIR})
    set(HEADER_BIN "${WORK_DIR}/boot_header.bin")
    set(HEADERLESS_BIN "${WORK_DIR}/headerless.bin")
    set(SIGN_YML "${WORK_DIR}/mbi_sign.yml")

    execute_process(COMMAND nxpimage utils binary-image extract
        -b ${INPUT_BIN}
        -a 0x0
        -s ${HEADER_SIZE}
        -o ${HEADER_BIN}
        OUTPUT_QUIET
        COMMAND_ERROR_IS_FATAL ANY)

    execute_process(COMMAND nxpimage utils binary-image extract
        -b ${INPUT_BIN}
        -a ${HEADER_SIZE}
        -s 0x0
        -o ${HEADERLESS_BIN}
        OUTPUT_QUIET
        COMMAND_ERROR_IS_FATAL ANY)

    file(WRITE ${SIGN_YML}
        "family: rw612
revision: latest
outputImageExecutionTarget: xip
outputImageAuthenticationType: signed
masterBootOutputFile: ${MBI_BIN}
inputImageFile: ${HEADERLESS_BIN}
outputImageExecutionAddress: ${EXEC_ADDRESS}
certBlock: ${CONFIG_EL2GO_CERT_BLOCK}
signer: type=file;file_path=${CONFIG_EL2GO_PRIVATE_KEY}
")

    execute_process(COMMAND nxpimage mbi export
        -c ${SIGN_YML}
        OUTPUT_VARIABLE NXPIMAGE_OUTPUT
        COMMAND_ERROR_IS_FATAL ANY)
    message(STATUS "${NXPIMAGE_OUTPUT}")

    # Put the boot header back in front of the signed MBI
    execute_process(COMMAND ${CMAKE_COMMAND} -E cat ${HEADER_BIN} ${MBI_BIN}
        OUTPUT_FILE ${INPUT_BIN}
        COMMAND_ERROR_IS_FATAL ANY)
endfunction()

sign_plain()

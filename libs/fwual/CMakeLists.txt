# Copyright 2026 NXP
#
# SPDX-License-Identifier: Apache-2.0
#

include(add_target_sources)

set(FWUAL_SOURCES
    fwual.c
)

if(NOT BUILD_ZEPHYR)
    project(fwual VERSION ${CMAKE_PROJECT_VERSION} LANGUAGES C)

    add_library(${PROJECT_NAME} ${FWUAL_SOURCES})

    set_target_properties(${PROJECT_NAME} PROPERTIES
        VERSION ${PROJECT_VERSION}
        SOVERSION ${PROJECT_VERSION_MAJOR}
        C_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON
    )

    target_include_directories(${PROJECT_NAME} PUBLIC
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include/${EL2GO_AGENT_INSTALL_NAME}>
    )

    target_include_directories(${PROJECT_NAME} PRIVATE
        ${CMAKE_SOURCE_DIR}/priv
        ${CMAKE_SOURCE_DIR}/libs/osal/include
    )

    # ============================================================================
    # INSTALLATION
    # ============================================================================

    install(TARGETS ${PROJECT_NAME}
        EXPORT ${PROJECT_NAME}-targets
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    )

    install(FILES
        ${CMAKE_SOURCE_DIR}/include/fwual/fwual.h
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/${EL2GO_AGENT_INSTALL_NAME}/fwual
    )

    install(EXPORT ${PROJECT_NAME}-targets
        FILE ${PROJECT_NAME}-targets.cmake
        NAMESPACE el2go::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/${EL2GO_AGENT_INSTALL_NAME}/${PROJECT_NAME}
    )

    include(CMakePackageConfigHelpers)

    configure_package_config_file(
        ${CMAKE_CURRENT_SOURCE_DIR}/${PROJECT_NAME}-config.cmake.in
        ${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}-config.cmake
        INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/${EL2GO_AGENT_INSTALL_NAME}/${PROJECT_NAME}
    )

    write_basic_package_version_file(
        ${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}-config-version.cmake
        VERSION ${PROJECT_VERSION}
        COMPATIBILITY SameMajorVersion
    )

    install(FILES
        ${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}-config.cmake
        ${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}-config-version.cmake
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/${EL2GO_AGENT_INSTALL_NAME}/${PROJECT_NAME}
    )
else()
    add_private_sources(fwual ${FWUAL_SOURCES})
    add_private_directories(fwual
        ${PROJECT_ROOT}/include
        ${PROJECT_ROOT}/priv
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )

    # Common core: the public API on top of the backend hooks (fwual_backend.h).
    # Its strong definitions replace the weak defaults of fwual.c. Without a
    # backend (FWUAL_BACKEND_NONE) only fwual.c is built.
    if(CONFIG_FWUAL_CORE)
        add_private_sources(fwual
            ${CMAKE_CURRENT_SOURCE_DIR}/src/fwual_core.c
        )
        add_private_directories(fwual
            ${PROJECT_ROOT}/libs/net_crypto
        )

        # Library-local OSAL: persisted FWUAL state (fwual_persist.h).
        add_subdirectory(src/osal)
    endif()

    # Backend: implements the hooks of fwual_backend.h (exactly one is selected).
    add_subdirectory(mcuboot)
    add_subdirectory(rom_dualboot)
endif()

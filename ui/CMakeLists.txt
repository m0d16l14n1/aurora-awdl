# SPDX-License-Identifier: GPL-2.0-only
# The AWDL window, popup and panel widget. The logic is Rust (core/), the looks are QML (qml/), and
# src/ holds the two together. docs/ui.md has the picture of it.
cmake_minimum_required(VERSION 3.24)
project(aurora-awdl-ui VERSION 2.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(Qt6 6.8 REQUIRED COMPONENTS Core Gui Qml Quick Svg Network)
qt_standard_project_setup(REQUIRES 6.8)
include(GNUInstallDirs)

# --- The core: a static library that cargo builds
set(AWDL_RUST_TARGET "" CACHE STRING "Rust target triple, if not this computer's")
set(rust_dir "${CMAKE_CURRENT_BINARY_DIR}/rust")
set(rust_out "${rust_dir}/release")
set(rust_args build --release --locked --lib --target-dir "${rust_dir}")
if(AWDL_RUST_TARGET)
  set(rust_out "${rust_dir}/${AWDL_RUST_TARGET}/release")
  list(APPEND rust_args --target "${AWDL_RUST_TARGET}")
endif()
if(MSVC)
  set(rust_lib "${rust_out}/awdl_ui_core.lib")
else()
  set(rust_lib "${rust_out}/libawdl_ui_core.a")
endif()
find_program(CARGO cargo REQUIRED HINTS "$ENV{HOME}/.cargo/bin")
file(GLOB rust_sources CONFIGURE_DEPENDS core/src/*.rs)
add_custom_command(OUTPUT "${rust_lib}"
  COMMAND "${CARGO}" ${rust_args}
  DEPENDS ${rust_sources} core/Cargo.toml core/Cargo.lock
  WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/core"
  COMMENT "The core (cargo)" VERBATIM USES_TERMINAL)
add_custom_target(awdl_core_build DEPENDS "${rust_lib}")
add_library(awdl_core INTERFACE)
add_dependencies(awdl_core awdl_core_build)
target_link_libraries(awdl_core INTERFACE "${rust_lib}")
if(WIN32)
  target_link_libraries(awdl_core INTERFACE ws2_32 userenv ntdll bcrypt advapi32 synchronization)
else()
  target_link_libraries(awdl_core INTERFACE pthread dl m)
endif()

# --- The QML module: a library that the program and Plasma's widget share
if(WIN32)
  set(kind STATIC)
else()
  set(kind SHARED)
  set(CMAKE_CXX_VISIBILITY_PRESET hidden)
endif()
file(GLOB qml_files RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}" CONFIGURE_DEPENDS qml/*.qml)
if(WIN32)
  list(REMOVE_ITEM qml_files qml/LayerPopup.qml)
else()
  list(REMOVE_ITEM qml_files qml/WinTray.qml)
endif()
foreach(file ${qml_files})
  get_filename_component(name "${file}" NAME)
  set_source_files_properties("${file}" PROPERTIES QT_RESOURCE_ALIAS "${name}")
endforeach()
set_source_files_properties(qml/Theme.qml PROPERTIES QT_QML_SINGLETON_TYPE TRUE)
set(QT_QML_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/qml")
qt_add_library(awdl_ui ${kind})
qt_add_qml_module(awdl_ui
  URI org.aurora.awdl
  VERSION 1.0
  RESOURCE_PREFIX /qt/qml
  QML_FILES ${qml_files}
  SOURCES src/core.cpp src/core.h src/icons.cpp src/icons.h src/rowmodel.cpp src/rowmodel.h src/shell.cpp src/shell.h src/awdl_core.h
  DEPENDENCIES QtQuick
)
target_include_directories(awdl_ui PUBLIC src)
target_link_libraries(awdl_ui PUBLIC Qt6::Gui Qt6::Qml PRIVATE Qt6::Quick Qt6::Svg awdl_core)
if(WIN32)
  target_link_libraries(awdl_ui PRIVATE dwmapi)
else()
  target_compile_definitions(awdl_ui PUBLIC AWDL_SHARED PRIVATE AWDL_BUILDING)
  target_link_options(awdl_ui PRIVATE -Wl,--exclude-libs,ALL -Wl,-z,defs)
endif()

# --- The program
qt_add_executable(aurora-awdl-ui src/main.cpp)
target_compile_definitions(aurora-awdl-ui PRIVATE AWDL_VERSION="${PROJECT_VERSION}")
qt_add_resources(aurora-awdl-ui icon PREFIX / BASE ../packaging/icons FILES ../packaging/icons/org.aurora.Awdl.svg)
target_link_libraries(aurora-awdl-ui PRIVATE awdl_ui Qt6::Quick Qt6::Network)
if(WIN32)
  target_link_libraries(aurora-awdl-ui PRIVATE awdl_uiplugin)
  # Its picture for Explorer, the Start menu and Settings, and its version
  enable_language(RC)
  configure_file(windows/app.rc.in app.rc @ONLY)
  target_sources(aurora-awdl-ui PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/app.rc")
  set_target_properties(aurora-awdl-ui PROPERTIES WIN32_EXECUTABLE TRUE OUTPUT_NAME "AWDL")
endif()

# --- Installing. On Linux the module goes where Plasma finds it too
if(NOT WIN32)
  include(GNUInstallDirs)
  set(AWDL_QML_DIR "${QT6_INSTALL_PREFIX}/${QT6_INSTALL_QML}" CACHE PATH "Where Qt looks for QML modules")
  set(module "${AWDL_QML_DIR}/org/aurora/awdl")
  set_target_properties(awdl_ui awdl_uiplugin PROPERTIES INSTALL_RPATH "$ORIGIN")
  set_target_properties(aurora-awdl-ui PROPERTIES INSTALL_RPATH "${module}")
  install(TARGETS awdl_ui awdl_uiplugin LIBRARY DESTINATION "${module}" NAMELINK_SKIP)
  install(FILES "${CMAKE_CURRENT_BINARY_DIR}/qml/org/aurora/awdl/qmldir" DESTINATION "${module}")
  install(TARGETS aurora-awdl-ui RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
endif()

# Copyright (C) 2025-2026 Interpretica Unipessoal Lda

sources = [
    'tsapi_evo.c',
    'tsapi_agent.c',
    'tsapi_trace.c',
    'tsapi_odhcp6c.c',
]

ts_lib = static_library('ts_lib', sources,
                        dependencies: test_deps,
                        include_directories: lib_dir)

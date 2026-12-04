target_sources(sheller_engine PRIVATE
  engine.cpp
  alloc_space.cpp
  alloc_space.h
  rebuild.cpp
  rebuild_probe.h
  rebuild_state.cpp
  rebuild_state.h
  behavior_fact.h
  boundary_dispatch.h
  diag_trace.h
  avx_shim.cpp
  avx_shim.h
  engine_hooks.cpp
  engine_hooks.h
  esp_target.cpp
  esp_target.h
  exception_pipeline.cpp
  exception_pipeline.h
  guest_objects.cpp
  guest_objects.h
  intercept.cpp
  intercept.h
  boundary_manifest.cpp
  boundary_manifest.h
  boundary_metadata.cpp
  boundary_metadata.h
  dll_loader.cpp
  dll_loader.h
  loader_route.cpp
  loader_route.h
  log_state.cpp
  run.cpp
  run.h
  run_apply.cpp
  run_apply.h
  run_facts.cpp
  run_facts.h
  run_plan.cpp
  run_plan.h
  seh_dispatcher.cpp
  seh_dispatcher.h
  syscall_dispatch.cpp
  syscall_dispatch.h
  exception_layout.cpp
  exception_layout.h
  mem_region_map.cpp
  mem_region_map.h
  native_gate.cpp
  native_gate.h
  write_ledger.cpp
  write_ledger.h
  dump_writer.cpp
  dump_writer.h)

# The synthetic admission's test-facing declaration (craft.cpp defines it; the
# differential admission test drives it directly).
target_sources(sheller_engine PRIVATE craft_admission.h)

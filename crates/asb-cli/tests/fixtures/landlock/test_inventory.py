"""Offline inventory completeness checks; no kernel, tracing or network needed."""
import copy
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[5]
SPEC = importlib.util.spec_from_file_location("landlock_inventory", ROOT / "scripts/update_landlock_inventory.py")
inventory = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(inventory)
CORE = ROOT / "crates/asb-cli/src/collectors/adapters/landlock_filesystem_diagnostic/core/landlock_core.bpf.c"
INVENTORY = ROOT / "crates/asb-cli/src/collectors/adapters/landlock_filesystem_diagnostic/inventory.json"
GENERIC_FALLBACKS = {
    "security_capable": (34, "OPERATION_CAPABILITY"),
    "security_capset": (35, "OPERATION_CAPSET"),
    "security_mmap_addr": (36, "OPERATION_MMAP_ADDRESS"),
    "security_vm_enough_memory_mm": (37, "OPERATION_MEMORY_RESERVE"),
}
NAMESPACE_COPY_HOOK_ID = 38


def validate_generic_fallbacks(document):
    """Allow only explicitly reviewed paired generic probes and wire IDs."""
    sections = re.findall(r'SEC\("f(entry|exit)/(security_[a-z_]+)"\)', document)
    expected = [(direction, name) for name in GENERIC_FALLBACKS
                for direction in ("entry", "exit")]
    if sorted(sections) != sorted(expected):
        raise ValueError("unexpected, missing, or duplicate generic security probe")
    for name, (identifier, operation) in GENERIC_FALLBACKS.items():
        for direction in ("enter", "exit"):
            section = "entry" if direction == "enter" else "exit"
            pattern = (rf'SEC\("f{section}/{name}"\)\s*int\s+'
                       rf'BPF_PROG\(landlock_{name}_{direction}\b[^{{]*\)\s*'
                       rf'\{{([^{{}}]*)\}}')
            matches = re.findall(pattern, document, re.S)
            if len(matches) != 1:
                raise ValueError("generic security probe has missing or mismatched program")
            expected_call = (f"enter_capset({identifier}, old, inheritable)"
                             if name == "security_capset" and direction == "enter"
                             else f"enter_hook({identifier}, {operation}," if direction == "enter"
                             else f"exit_hook({identifier}, result)")
            if expected_call not in matches[0]:
                raise ValueError("generic security probe uses unexpected wire ID or operation")
    if "return enter_hook(hook, OPERATION_CAPSET, requested, previous, permitted, known ? 0 : 1);" not in document:
        raise ValueError("generic capability probe does not retain capset operation and read status")
    # No extra generic security symbols may be smuggled outside their sections.
    symbols = set(re.findall(r'\bsecurity_[a-z_]+\b', document))
    if symbols != set(GENERIC_FALLBACKS):
        raise ValueError("unreviewed generic security symbol")


class InventoryTests(unittest.TestCase):
    def test_lifecycle_diagnostic_bits_cover_all_gap_sites(self):
        bpf = (CORE.parent / "landlock_core.bpf.c").read_text()
        helper = (CORE.parent / "landlock_core.c").read_text()
        self.assertEqual(bpf.count("__sync_fetch_and_add(&stats->lifecycle_gaps, 1)"), 6)
        for cause in ("LIFECYCLE_IDENTITY_MISMATCH", "LIFECYCLE_FORK_MISSING_START",
                      "LIFECYCLE_FORK_MAP_UPDATE", "LIFECYCLE_FORK_PARENT_MISMATCH",
                      "LIFECYCLE_AMBIGUOUS_EXEC"):
            self.assertIn("__sync_fetch_and_add(&stats->lifecycle_causes[" + cause + "], 1)", bpf)
        self.assertIn("if (depths_left) total->reserved |= LIFECYCLE_RESIDUAL_DEPTH", helper)
        self.assertIn("if (admitted_left) total->reserved |= LIFECYCLE_RESIDUAL_ADMITTED", helper)
        self.assertIn("LIFECYCLE_DIAGNOSTIC_V1 | lifecycle_cause_bits(&instance->receipt)", helper)
        self.assertIn("lifecycle_failure(LIFECYCLE_GENERATION_MISMATCH)", bpf)
        self.assertIn("lifecycle_failure(LIFECYCLE_OWNER_RACE)", bpf)
        self.assertIn("landlock_file_owner_registered", helper)

    def setUp(self):
        (ROOT / "target").mkdir(exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=ROOT / "target")
        self.source = Path(self.temporary.name)
        directory = self.source / "security/landlock"
        directory.mkdir(parents=True)
        for filename in inventory.IMPLEMENTATIONS.values():
            (directory / filename).write_text("")
        self.file = directory / "fs.c"
        auxiliary = "\n".join(f"LSM_HOOK_INIT({name}, aux_{name})," for name in inventory.AUXILIARY_HOOKS['filesystem'])
        self.file.write_text("""
static int required(void) { return LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR; }
static int open_hook(void) { return required(); }
static int mkdir_hook(void) { return LANDLOCK_ACCESS_FS_MAKE_DIR; }
LSM_HOOK_INIT(file_open, open_hook),
LSM_HOOK_INIT(path_mkdir, mkdir_hook),
""" + auxiliary)
        self.entries = [dict(subsystem="filesystem", kind="access-right", symbol=symbol, hooks=[hook])
                        for symbol, hook in [("LANDLOCK_ACCESS_FS_READ_FILE", "file_open"),
                                             ("LANDLOCK_ACCESS_FS_READ_DIR", "file_open"),
                                             ("LANDLOCK_ACCESS_FS_MAKE_DIR", "path_mkdir")]]

    def tearDown(self):
        self.temporary.cleanup()

    def test_registered_matrix_and_transitive_right_routes_are_accepted(self):
        inventory.validate_mappings(self.source, self.entries)

    def test_stale_right_to_existing_hook_mapping_is_rejected(self):
        changed = copy.deepcopy(self.entries)
        changed[0]['hooks'] = ['path_mkdir']
        with self.assertRaisesRegex(ValueError, "no source-derived route"):
            inventory.validate_mappings(self.source, changed)

    def test_new_unmapped_enforcement_hook_is_rejected(self):
        self.file.write_text(self.file.read_text() + "\nLSM_HOOK_INIT(file_permission, permission_hook),\n")
        with self.assertRaisesRegex(ValueError, "unmapped"):
            inventory.validate_mappings(self.source, self.entries)

    def test_comments_cannot_supply_missing_semantic_mapping(self):
        self.file.write_text(self.file.read_text().replace(
            "LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR",
            "/* LANDLOCK_ACCESS_FS_READ_FILE */ LANDLOCK_ACCESS_FS_READ_DIR"))
        with self.assertRaisesRegex(ValueError, "no source-derived route"):
            inventory.validate_mappings(self.source, self.entries)

    def test_generator_rejects_an_unpinned_kernel_before_reading_headers(self):
        with patch.object(inventory.subprocess, "check_output", return_value="wrong-revision\n"):
            with self.assertRaisesRegex(ValueError, "inventory requires Linux"):
                inventory.generate(self.source)

    def test_right_extraction_does_not_confuse_control_flags(self):
        text = "#define LANDLOCK_ACCESS_FS_READ_FILE (1ULL << 2)\n#define LANDLOCK_CREATE_RULESET_VERSION (1U << 0)\n"
        self.assertEqual(inventory.shifted_constants(text, "LANDLOCK_ACCESS_FS_"),
                         [("LANDLOCK_ACCESS_FS_READ_FILE", 4)])

    def test_core_matrix_covers_each_reviewed_implementation_hook_once(self):
        document = CORE.read_text()
        captured = re.findall(r"^LANDLOCK_HOOK\(hook_([a-z_]+),\s*(\d+),", document, re.M)
        hooks = [hook for hook, _ in captured]
        identifiers = [int(identifier) for _, identifier in captured]
        self.assertIn("return enter_hook(28, OPERATION_CAPABILITY", document)
        hooks.append("capable")
        identifiers.append(28)
        self.assertIn("return enter_namespace_hook(32, ns);", document)
        self.assertIn("return enter_namespace_hook(33, ns);", document)
        hooks.extend(["namespace_init", "namespace_install"])
        identifiers.extend([32, 33])
        self.assertIn("return enter_file_hook(1, OPERATION_OPEN, file, 0);", document)
        self.assertIn("return enter_file_hook(3, OPERATION_IOCTL, file, cmd);", document)
        hooks.extend(["file_open", "file_truncate", "file_ioctl", "file_ioctl_compat"])
        identifiers.extend([1, 2, 3, 4])
        self.assertIn("return enter_socket_hook(19, OPERATION_NETWORK_BIND", document)
        self.assertIn("return enter_socket_hook(20, OPERATION_NETWORK_CONNECT", document)
        self.assertIn("return enter_socket_hook(21, OPERATION_NETWORK_SEND", document)
        hooks.extend(["socket_bind", "socket_connect", "socket_sendmsg"])
        identifiers.extend([19, 20, 21])
        self.assertIn("BPF_PROG(landlock_hook_capset_enter", document)
        self.assertIn("BPF_PROG(landlock_hook_mmap_addr_enter", document)
        self.assertIn("BPF_PROG(landlock_hook_vm_enough_memory_enter", document)
        hooks.extend(["capset", "mmap_addr", "vm_enough_memory"])
        identifiers.extend([29, 30, 31])
        self.assertIn("BPF_PROG(landlock_hook_file_send_sigiotask_enter", document)
        self.assertIn("return exit_async_signal(result);", document)
        hooks.append("file_send_sigiotask")
        identifiers.append(22)
        ipc = {
            "ptrace_access_check": 23,
            "ptrace_traceme": 24,
            "task_kill": 25,
            "unix_may_send": 26,
            "unix_stream_connect": 27,
        }
        for hook, identifier in ipc.items():
            self.assertIn(f'BPF_PROG(landlock_hook_{hook}_enter', document)
            self.assertIn(f'return exit_hook({identifier}, result);', document)
        hooks.extend(ipc)
        identifiers.extend(ipc.values())
        typed = {
            "move_mount": 5,
            "path_link": 6,
            "path_mkdir": 7,
            "path_mknod": 8,
            "path_rename": 9,
            "path_rmdir": 10,
            "path_symlink": 11,
            "path_truncate": 12,
            "path_unlink": 13,
            "sb_mount": 14,
            "sb_pivotroot": 15,
            "sb_remount": 16,
            "sb_umount": 17,
            "unix_find": 18,
        }
        topology = {"sb_mount", "sb_pivotroot", "sb_remount", "sb_umount"}
        for hook, identifier in typed.items():
            if hook in topology:
                self.assertIn(f'LANDLOCK_TOPOLOGY_HOOK(hook_{hook}, {identifier},', document)
            else:
                self.assertIn(f'BPF_PROG(landlock_hook_{hook}_enter', document)
                self.assertIn(f'return exit_hook({identifier}, result);', document)
        hooks.extend(typed)
        identifiers.extend(typed.values())
        expected = sorted({
            hook for entry in json.loads(INVENTORY.read_text())["interfaces"]
            for hook in entry["hooks"]
        })
        self.assertEqual(sorted(hooks), expected)
        self.assertEqual(sorted(identifiers), list(range(1, len(expected) + 1)))
        self.assertIn("sched_process_fork", document)
        self.assertIn("sched_process_exec", document)
        self.assertIn("sched_process_exit", document)
        validate_generic_fallbacks(document)

    def test_generic_probe_policy_rejects_unreviewed_or_incomplete_fallbacks(self):
        document = CORE.read_text()
        validate_generic_fallbacks(document)
        for altered in [
            document + '\nSEC("fentry/security_unreviewed") int extra(void) { return 0; }\n',
            document.replace('SEC("fexit/security_capset")', 'SEC("fexit/security_unreviewed")'),
            document.replace('return exit_hook(34, result);', 'return exit_hook(35, result);'),
            document.replace('return enter_capset(35, old, inheritable);', 'return enter_capset(34, old, inheritable);'),
            document.replace('return enter_hook(hook, OPERATION_CAPSET,', 'return enter_hook(hook, OPERATION_NONE,'),
            document.replace('landlock_security_capable_enter', 'landlock_security_capable_extra'),
            document + '\n/* security_unreviewed */\n',
        ]:
            with self.subTest(altered=altered[-120:]):
                with self.assertRaises(ValueError):
                    validate_generic_fallbacks(altered)

    def test_core_protocol_flushes_at_readiness_and_boundaries(self):
        document = (CORE.parent / "landlock_core.c").read_text()
        self.assertIn("if (fflush(stdout)) goto fail;", document)
        self.assertIn("if (fflush(stdout)) { reader->truncations++; break; }", document)
        self.assertIn("if (!boundary_integrity_ok(instance, reader) || fflush(stdout)) return -1;", document)
        self.assertIn("if (emit(3, &total, sizeof(total)) || fflush(stdout)) goto fail;", document)

    def test_owner_generation_guards_use_locked_updates_and_both_hook_boundaries(self):
        document = CORE.read_text()
        registration = document.split("SEC(\"fentry/hook_file_set_fowner\")", 1)[1].split("SEC(\"fexit/hook_file_set_fowner\")", 1)[0]
        self.assertIn("if (!owner && !admitted) return 0;", registration)
        self.assertIn("owner->pid = admitted && generation && process_generation ? identity.tgid : 0;", registration)
        self.assertIn("owner->process_start_boottime_ns = process_generation;", registration)
        self.assertIn("if (admitted && (!generation || !process_generation)) lifecycle_failure", registration)
        self.assertIn("owner->active++", registration)
        self.assertIn("owner->sequence++", registration)
        self.assertIn("ambiguous = owner->active", registration)
        self.assertIn("registered <= owner->delivery_high_water_ns", registration)
        self.assertIn("bpf_spin_lock(&owner->lock)", registration)
        complete = document.split("SEC(\"fexit/hook_file_set_fowner\")", 1)[1].split("SEC(\"fentry/hook_file_free_security\")", 1)[0]
        self.assertIn("owner->active--", complete)
        delivery = document.split("static __always_inline int enter_async_signal", 1)[1].split("static __always_inline void release_task", 1)[0]
        self.assertIn("pending.owner_sequence = owner->sequence", delivery)
        self.assertIn("pending.actor_process_start_boottime_ns = owner->process_start_boottime_ns", delivery)
        self.assertIn("owner->delivery_high_water_ns = delivery_ns", delivery)
        self.assertIn("delivery_ns <= owner->registered_ns", delivery)
        self.assertIn("owner->active || owner->sequence != pending->owner_sequence", delivery)
        self.assertIn("lifecycle_failure(LIFECYCLE_OWNER_RACE)", delivery)
        self.assertGreaterEqual(document.count("pending->delivery_start_boottime_ns != BPF_CORE_READ"), 2)

    def test_core_fallback_selection_retains_maximal_loadable_subset(self):
        # Compile and exercise the same bounded selector used by the reader.
        harness = self.source / "selection.c"
        harness.write_text('''
#define ASB_FALLBACK_SELECTION_TEST
#include "landlock_core.c"
#include <assert.h>

static unsigned bits(unsigned value) {
  unsigned count = 0;
  for (; value; value >>= 1) count += value & 1U;
  return count;
}
int main(void) {
  for (unsigned available = 0; available < 32; available++) {
    unsigned seen = 0, mask = available, size = bits(available), previous = 5;
    do {
      assert(!(mask & ~available));
      assert(!(seen & (1U << mask)));
      assert(bits(mask) <= previous);
      previous = bits(mask);
      seen |= 1U << mask;
      mask = fallback_next(available, mask, &size);
    } while (mask != 32);
    for (unsigned candidate = 0; candidate < 32; candidate++)
      assert(!!(seen & (1U << candidate)) == !(candidate & ~available));
  }
  /* If only the last probe fails, retain all four earlier probes. */
  unsigned mask = 31, size = 5;
  while (mask != 32 && (mask & 16)) mask = fallback_next(31, mask, &size);
  assert(mask == 15);
  /* Incompatible pairs retain a maximum-sized compatible set. */
  mask = 31; size = 5;
  while (mask != 32 && (mask & 3) == 3) mask = fallback_next(31, mask, &size);
  assert(mask != 32 && bits(mask) == 4);
  return 0;
}
''')
        binary = self.source / "selection"
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(CORE.parent),
                        str(harness), "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True)

    def test_namespace_copy_probe_is_paired_filtered_and_source_distinct(self):
        document = CORE.read_text()
        self.assertIn("#define ASB_COPY_NAMESPACE_FLAGS 0x6e020080ULL", document)
        flags = 0x6e020080
        for selected in (0x80, 0x20000, 0x2000000, 0x4000000, 0x8000000, 0x20000000, 0x40000000):
            self.assertTrue(flags & selected)
        self.assertEqual(flags & 0x10000000, 0)  # user namespaces are tracked separately
        entry = document.split('SEC("fentry/copy_namespaces")', 1)[1].split('SEC("fexit/copy_namespaces")', 1)[0]
        exit = document.split('SEC("fexit/copy_namespaces")', 1)[1].split('SEC("fentry/hook_ptrace_access_check")', 1)[0]
        self.assertIn("if (!(flags & ASB_COPY_NAMESPACE_FLAGS)) return 0;", entry)
        self.assertIn("if (!(flags & ASB_COPY_NAMESPACE_FLAGS)) return 0;", exit)
        self.assertIn(f"enter_hook({NAMESPACE_COPY_HOOK_ID}, OPERATION_NAMESPACE_COPY, flags & ASB_COPY_NAMESPACE_FLAGS", entry)
        self.assertIn("struct task_struct *task, int result", exit)
        self.assertIn(f"exit_hook({NAMESPACE_COPY_HOOK_ID}, result)", exit)

    def test_namespace_copy_btf_signature_fails_closed(self):
        harness = self.source / "namespace_btf.c"
        helper = (CORE.parent / "landlock_core.c").read_text()
        function = helper.split("static bool copy_namespaces_signature", 1)[1].split(
            "static bool has_hook", 1)[0]
        harness.write_text(r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
struct btf_type { uint32_t name_off, info, type, size, encoding; };
struct btf_param { uint32_t name_off, type; };
struct btf { struct btf_type types[8]; struct btf_param args[2]; int present; };
enum { INT = 1, STRUCT = 4, PTR = 2, PROTO = 13, FUNC = 12 };
#define BTF_KIND_FUNC FUNC
#define BTF_INT_SIGNED 1
static int btf__find_by_name_kind(const struct btf *b, const char *name, int kind)
{ return b->present && !strcmp(name, "copy_namespaces") && kind == FUNC ? 1 : -1; }
static const struct btf_type *btf__type_by_id(const struct btf *b, uint32_t id)
{ return id > 0 && id < 8 ? &b->types[id] : NULL; }
#define btf_is_func_proto(t) ((t)->info == PROTO)
#define btf_vlen(t) ((t)->size)
#define btf_params(t) ((const struct btf_param *)((t) + 1))
#define btf_is_int(t) ((t)->info == INT)
#define btf_is_typedef(t) (false)
#define btf_is_const(t) (false)
#define btf_is_volatile(t) (false)
#define btf_is_restrict(t) (false)
#define btf_int_encoding(t) ((t)->encoding)
#define btf_is_ptr(t) ((t)->info == PTR)
#define btf_is_struct(t) ((t)->info == STRUCT)
static const char *btf__name_by_offset(const struct btf *b, uint32_t off)
{ (void)b; return off == 1 ? "task_struct" : "other"; }
static bool copy_namespaces_signature''' + function + r'''
int main(void) {
  struct btf b = {0};
  b.present = 1;
  b.types[1] = (struct btf_type){.info=FUNC, .type=2};
  b.types[2] = (struct btf_type){.info=PROTO, .type=5, .size=2};
  /* The mock places function parameters directly after the prototype. */
  struct btf_param *args = (struct btf_param *)&b.types[3];
  args[0].type = 6; args[1].type = 7;
  b.types[5] = (struct btf_type){.info=INT, .size=4, .encoding=1};
  b.types[6] = (struct btf_type){.info=INT, .size=8};
  b.types[7] = (struct btf_type){.info=PTR, .type=4};
  b.types[4] = (struct btf_type){.info=STRUCT, .name_off=1};
  assert(copy_namespaces_signature(&b));
  b.types[2].type = 7; assert(!copy_namespaces_signature(&b)); b.types[2].type = 5;
  b.types[2].size = 1; assert(!copy_namespaces_signature(&b)); b.types[2].size = 2;
  b.types[6].size = 4; assert(!copy_namespaces_signature(&b)); b.types[6].size = 8;
  b.types[4].name_off = 2; assert(!copy_namespaces_signature(&b)); b.types[4].name_off = 1;
  b.present = 0; assert(!copy_namespaces_signature(&b));
  return 0;
}
''')
        binary = self.source / "namespace_btf"
        subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", str(harness),
                        "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True)

    def test_boundary_socket_protocol_without_bpf_privileges(self):
        binary = self.source / "boundary"
        fixture = ROOT / "crates/asb-cli/tests/fixtures/landlock/boundary_unprivileged.c"
        subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-I", str(CORE.parent),
                        str(fixture), "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True, timeout=10)

    def test_core_fexit_matrix_has_target_accurate_return_slots(self):
        document = CORE.read_text()
        self.assertNotIn("BPF_PROG(landlock_##name##_exit, int result)", document)
        self.assertIn("BPF_PROG(landlock_##name##_exit, __VA_ARGS__, int result)", document)
        self.assertIn("BPF_PROG(landlock_hook_path_rename_exit", document)
        self.assertIn("BPF_PROG(landlock_hook_capset_exit", document)
        self.assertIn("BPF_PROG(landlock_hook_capable_exit, const struct cred *cred", document)
        self.assertIn("BPF_PROG(landlock_hook_namespace_init_exit", document)

    def test_core_settles_task_exit_and_reader_checks_residual_maps(self):
        program = CORE.read_text()
        reader = (CORE.parent / "landlock_core.c").read_text()
        self.assertIn('SEC("tracepoint/sched/sched_process_exit")', program)
        self.assertIn("release_task((struct task_struct *)bpf_get_current_task_btf());", program)
        cleanup = program[program.index("static __always_inline void release_task"):]
        cleanup = cleanup[:cleanup.index('SEC("tp_btf/sched_process_fork")')]
        bound = re.search(r"for \(hook = 1; hook <= (\d+); hook\+\+\)", cleanup)
        self.assertIsNotNone(bound, "task exit cleanup must have an explicit bounded hook range")
        reader_hooks = [int(identifier) for identifier in re.findall(r'\{(\d+), "[a-z_]+"\}', reader)]
        self.assertTrue(reader_hooks, "reader hook inventory must not be empty")
        highest_hook = max(*reader_hooks, NAMESPACE_COPY_HOOK_ID,
                           *(identifier for identifier, _ in GENERIC_FALLBACKS.values()))
        self.assertGreaterEqual(int(bound.group(1)), highest_hook)
        self.assertIn("landlock_file_owner_register", program)
        self.assertIn("landlock_file_owner_release", program)
        self.assertIn("file_owners", program)
        self.assertIn("bpf_map_delete_elem(&inflight, &key) == 0", program)
        self.assertIn("count_entries(inflight)", reader)
        self.assertIn("count_entries(depths)", reader)
        self.assertIn("admitted_remainder(admitted, &live_admitted)", reader)
        self.assertIn("return error == -ENOENT ? count : UINT64_MAX;", reader)
        collection = reader[reader.index("static void collect_events"):reader.index("int main(")]
        self.assertRegex(collection, r"if\s*\(\s*(\w+)\s*<\s*0\s*&&\s*\1\s*!=\s*-EINTR\s*\)\s*\{[^}]*reader->truncations\+\+\s*;\s*break\s*;")
        self.assertIn("uint32_t length, stream", reader)
        self.assertIn('"/proc/sys/vm/mmap_min_addr"', reader)
        self.assertIn("mmap_minimum", program)
        self.assertIn("owner_tracking", reader)
        self.assertIn("states[21].status = HOOK_UNSUPPORTED", reader)
        self.assertIn("Some kernels expose these symbols in BTF but cannot fentry-attach", reader)
        rollback = reader[reader.index("static void rollback_links"):reader.index("static void release_links")]
        self.assertIn("while (instance->links_count > before)", rollback)
        self.assertIn("bpf_link__destroy(instance->links[--instance->links_count])", rollback)
        self.assertIn("instance->detach_errors++", rollback)
        self.assertIn("rollback_links(instance, before)", reader)
        drain = reader[reader.index("static void drain_and_receipt"):]
        self.assertIn("if (!instance->ring)", drain)
        self.assertLess(drain.index("if (!instance->ring)"), drain.index("ring_buffer__poll"))
        self.assertIn("bpf_map__value_size(integrity) != sizeof(instance->receipt)", reader)

    def test_map_keys_have_explicit_initialized_padding(self):
        program = CORE.read_text()
        for name, members in {
            "depth_key": ("__u32 reserved0;", "__u16 reserved1;", "__u32 reserved2;"),
            "pending_key": ("__u32 reserved0;", "__u8 reserved1;", "__u32 reserved2;"),
        }.items():
            with self.subTest(key=name):
                declaration = program.split(f"struct {name} {{", 1)[1].split("};", 1)[0]
                for member in members:
                    self.assertIn(member, declaration)

    def test_fork_admission_checks_parent_task_lifetime(self):
        program = CORE.read_text()
        start = program.index('int BPF_PROG(landlock_admit_fork')
        end = program.index('SEC("tp_btf/sched_process_exec")', start)
        fork = program[start:end]
        self.assertIn('identity->tgid != BPF_CORE_READ(parent, tgid)', fork)
        self.assertIn('identity->start_ticks != task_start_ticks(parent)', fork)
        self.assertLess(fork.index('identity->start_ticks != task_start_ticks(parent)'),
                        fork.index('bpf_map_update_elem(&admitted_tasks, &child_tid'))
        self.assertIn('__sync_fetch_and_add(&stats->lifecycle_gaps, 1)', fork)

    def test_core_ignores_execs_outside_the_admitted_process_tree(self):
        program = CORE.read_text()
        start = program.index('int BPF_PROG(landlock_admit_exec')
        end = program.index('SEC("tracepoint/sched/sched_process_exit")', start)
        exec_hook = program[start:end]
        self.assertIn("if (!identity)\n        return 0;", exec_hook)
        self.assertIn("A leader exec preserves this task's pid and start-tick identity.", exec_hook)
        self.assertIn("if (old_pid != tid)", exec_hook)
        self.assertIn("__sync_fetch_and_add(&stats->lifecycle_gaps, 1)", exec_hook)
        self.assertIn("bpf_map_lookup_elem(&admitted_tasks, &old_pid)", exec_hook)
        self.assertNotIn("bpf_map_delete_elem", exec_hook)

    def test_core_marks_path_mkdir_as_a_directory_make(self):
        program = CORE.read_text()
        self.assertIn(
            "return enter_make_hook(7, dentry, mode | 0040000, 0);",
            program,
        )


if __name__ == "__main__":
    unittest.main()

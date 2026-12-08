#!/usr/bin/env python3
"""Build and audit the arm64e NativeAdrenoMetalV2.bundle for macOS 27 (zero Vulkan/Turnip/m2v)."""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

NATIVEMETAL_REPO = "https://github.com/UniXNU/NativeMetal.git"
NATIVEMETAL_COMMIT = "e6fc48081f8ccf01c17d11fe4aabb98128549158"
EXPECTED_MESA_COMMIT = "85fda3b36405bcaea8bffc64aa4f2651dc90770d"
TRIPLE = "arm64e-apple-macos27.0"
RUST_TRIPLE = "arm64e-apple-darwin"

MESA_COMPILER_PATCHES = (
    "patches/mesa/freedreno-tools-nir.patch",
    "patches/mesa/ir3-darwin-build-id.patch",
    "patches/mesa/ir3-portable-asm-roundtrip.patch",
    "patches/mesa/ir3-fragment-consts-leave-pipeline-space.patch",
)

MESA_COMPILER_ARCHIVES = (
    "src/freedreno/ir3/libfreedreno_ir3.a",
    "src/freedreno/isa/libir3encode.a",
    "src/freedreno/isa/libir3decode.a",
    "src/freedreno/common/libfreedreno_common.a",
    "src/compiler/nir/libnir.a",
    "src/compiler/isaspec/libisaspec.a",
    "src/compiler/libcompiler.a",
    "src/util/libmesa_util.a",
    "src/c11/impl/libmesa_util_c11.a",
    "src/util/libmesa_util_simd.a",
    "src/util/blake3/libblake3.a",
)

PAC_RENAMES = {
    "_pthread_create": "_nmb_pac_pthread_create",
    "__tlv_atexit": "_nmb_pac_tlv_atexit",
    "_atexit": "_nmb_pac_atexit",
    "___cxa_atexit": "_nmb_pac_cxa_atexit",
    "__dyld_register_func_for_add_image": "_nmb_pac_dyld_register_func_for_add_image",
    "__Unwind_Backtrace": "_nmb_pac_Unwind_Backtrace",
    "_dlsym": "_nmb_pac_dlsym",
}

FORBIDDEN_DYLIB_PATTERNS = ("libvulkan", "metal2vulkan", "freedreno", "turnip", "m2v")
FORBIDDEN_SYMBOL_REGEXES = (
    re.compile(r"metal2vulkan_runtime", re.I),
    re.compile(r"^_?vk(Create|Destroy|Allocate|Free|Queue|Cmd|GetInstanceProcAddr|GetDeviceProcAddr|_icd)"),
    re.compile(r"^_?tu_(device|queue|cmd|cs|bo|image|pipeline|shader|vk)"),
)

PM4_SOURCES = (
    "descriptors_a740.cpp",
    "emitter.cpp",
    "gmem_a740.cpp",
    "ib_writer.cpp",
    "sysmem_3d.cpp",
    "ubwc_a740.cpp",
)

AIR_SOURCES = (
    "mtlb_parser.cpp",
    "bitcode_reader.cpp",
    "air_metadata.cpp",
    "air_to_nir.cpp",
    "ir3_pipeline.cpp",
    "air_to_nir_cabi.cpp",
    "air_cache.cpp",
)


def require(ok: bool, msg: str) -> None:
    if not ok:
        raise SystemExit(f"[ERROR] {msg}")


def capture(cmd: list[str | Path], env: dict[str, str] | None = None, cwd: Path | None = None) -> str:
    return subprocess.check_output([str(c) for c in cmd], text=True, env=env, cwd=cwd).strip()


def run(cmd: list[str | Path], env: dict[str, str] | None = None, cwd: Path | None = None) -> None:
    print("+", " ".join(map(str, cmd)), flush=True)
    subprocess.run([str(c) for c in cmd], check=True, env=env, cwd=cwd)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def find_tool(name: str, extra_paths: tuple[str, ...] = ()) -> str | None:
    for cand in (*extra_paths, shutil.which(name) or ""):
        if cand and Path(cand).is_file():
            return str(Path(cand))
    return None


def sdk_has_mtl_forward_progress_usage(tools: dict[str, str]) -> bool:
    """Return True if the active macOS SDK declares MTLForwardProgressUsage."""
    probe = '#import <Metal/Metal.h>\nstatic_assert(sizeof(MTLForwardProgressUsage) > 0, "");\n'
    res = subprocess.run(
        [
            tools["clang++"], "-target", TRIPLE, "-isysroot", tools["sdk"],
            "-std=c++20", "-x", "objective-c++", "-fsyntax-only", "-",
        ],
        input=probe,
        text=True,
        capture_output=True,
    )
    return res.returncode == 0


def resolve_macos_tools(framework: Path) -> dict[str, str]:
    sdk = capture(["xcrun", "--sdk", "macosx", "--show-sdk-path"])
    clang = capture(["xcrun", "--sdk", "macosx", "--find", "clang"])
    clangxx = capture(["xcrun", "--sdk", "macosx", "--find", "clang++"])
    ar_tool = capture(["xcrun", "--sdk", "macosx", "--find", "ar"])
    strip_tool = capture(["xcrun", "--sdk", "macosx", "--find", "strip"])
    otool = capture(["xcrun", "--sdk", "macosx", "--find", "otool"])
    nm_tool = capture(["xcrun", "--sdk", "macosx", "--find", "nm"])
    lipo = capture(["xcrun", "--sdk", "macosx", "--find", "lipo"])
    iogpu = Path(sdk) / "System/Library/PrivateFrameworks/IOGPU.framework/IOGPU.tbd"
    require(iogpu.is_file(), f"Missing private IOGPU.tbd in macOS SDK: {iogpu}")

    cargo = find_tool("cargo", (str(Path.home() / ".cargo/bin/cargo"),))
    require(bool(cargo), "cargo not found")
    objcopy = find_tool(
        "llvm-objcopy",
        (
            "/opt/homebrew/opt/llvm/bin/llvm-objcopy",
            "/opt/homebrew/opt/llvm@22/bin/llvm-objcopy",
            "/usr/local/opt/llvm/bin/llvm-objcopy",
        ),
    )
    require(bool(objcopy), "llvm-objcopy not found")
    codesign = find_tool("codesign", ("/usr/bin/codesign",))
    require(bool(codesign), "codesign not found")
    pac_rewriter = framework / "scripts/rust-pac-rewrite.py"
    require(pac_rewriter.is_file(), f"Missing {pac_rewriter}")

    return {
        "sdk": sdk,
        "clang": clang,
        "clang++": clangxx,
        "ar": ar_tool,
        "strip": strip_tool,
        "otool": otool,
        "nm": nm_tool,
        "lipo": lipo,
        "cargo": cargo,
        "llvm_objcopy": objcopy,
        "codesign": codesign,
        "rust_pac_rewrite": str(pac_rewriter),
    }


def patch_nativemetal_source(source: Path) -> None:
    """Apply macOS 27.3 compile, safety, and A740/NIR optimizations to upstream NativeMetal main (e6fc480):
    1) Guard any remaining NMV2Heap emptyHeap checks behind NATIVE_METAL_ENABLE_VOLATILE_PURGE=1.
    2) Enable A740 1x sysmem default (sPreferSysmem1xA740 + post_color_tile_limit=1) from breezeczz/NativeMetal fca6962
       (verified on SM8550 Adreno 740, kill-switch NATIVE_METAL_PREFER_SYSMEM_1X=0).
    3) Add opt_undef_phi_cycles NIR pass from breezeczz/UniXNU-caihong cc0a82e to eliminate
       uninitialized SP register reads in structured-CFG shaders (e.g. VideoToolbox).
    """
    mm_path = source / "objc/NativeAdrenoMetalV2/NativeAdrenoMetalV2.mm"
    text = mm_path.read_text(encoding="utf-8")

    # Guard remaining heap emptyHeap volatile unmap checks behind opt-in env
    heap_old = "const BOOL emptyHeap = (_usedBytes == 0ULL && _res.token_id != 0 &&"
    heap_new = "const BOOL emptyHeap = nm_v2_volatile_backing_purge_enabled() && (_usedBytes == 0ULL && _res.token_id != 0 &&"
    if heap_old in text:
        text = text.replace(heap_old, heap_new)
    mm_path.write_text(text, encoding="utf-8")

    # 2) A740 1x sysmem default in cpp/pm4-a740/src/emitter.cpp (breezeczz/NativeMetal fca6962)
    emitter_path = source / "cpp/pm4-a740/src/emitter.cpp"
    et = emitter_path.read_text(encoding="utf-8")
    sysmem_old = (
        "                        static const bool sPreferSysmem1xA740 = []() {\n"
        "                            const char *e = getenv(\"NATIVE_METAL_PREFER_SYSMEM_1X\");\n"
        "                            return e && e[0] != '\\0' && e[0] != '0';\n"
        "                        }();"
    )
    sysmem_new = (
        "                        static const bool sPreferSysmem1xA740 = []() {\n"
        "                            const char *e = getenv(\"NATIVE_METAL_PREFER_SYSMEM_1X\");\n"
        "                            return !(e && e[0] == '0' && e[1] == '\\0');\n"
        "                        }();"
    )
    if sysmem_old in et:
        et = et.replace(sysmem_old, sysmem_new, 1)

    post_old = (
        "                        const bool a740_high_tile_color_demote =\n"
        "                            limits.chip_id == NM_ADRENO740_CHIP_ID &&\n"
        "                            !sPreferGmemTiled1x &&\n"
        "                            (rp.sample_count ? rp.sample_count : 1u) == 1u &&\n"
        "                            !is_fb_fetch_pass &&\n"
        "                            (gmem_active_tiles > 4u) &&"
    )
    post_new = (
        "                        static const bool sPreferSysmem1xPost = []() {\n"
        "                            const char *e = getenv(\"NATIVE_METAL_PREFER_SYSMEM_1X\");\n"
        "                            return !(e && e[0] == '0' && e[1] == '\\0');\n"
        "                        }();\n"
        "                        const uint32_t post_color_tile_limit = sPreferSysmem1xPost ? 1u : 4u;\n"
        "                        const bool a740_high_tile_color_demote =\n"
        "                            limits.chip_id == NM_ADRENO740_CHIP_ID &&\n"
        "                            !sPreferGmemTiled1x &&\n"
        "                            (rp.sample_count ? rp.sample_count : 1u) == 1u &&\n"
        "                            !is_fb_fetch_pass &&\n"
        "                            (gmem_active_tiles > post_color_tile_limit) &&"
    )
    if post_old in et:
        et = et.replace(post_old, post_new, 1)
    emitter_path.write_text(et, encoding="utf-8")

    # 3) opt_undef_phi_cycles NIR pass in cpp/air-to-nir/src/ir3_pipeline.cpp (breezeczz/UniXNU-caihong cc0a82e)
    ir3_path = source / "cpp/air-to-nir/src/ir3_pipeline.cpp"
    it = ir3_path.read_text(encoding="utf-8")
    if "opt_undef_phi_cycles" not in it:
        anchor = "bool run_frontend_nir_passes(nir_shader *nir, std::string &budget_err) {"
        require(anchor in it, "Expected run_frontend_nir_passes in ir3_pipeline.cpp")
        pass_code = """bool is_undef_forwarding_alu(nir_op op) {
    if (nir_op_is_selection(op) || nir_op_is_vec_or_mov(op)) return true;
    switch (op) {
        case nir_op_pack_32_2x16:
        case nir_op_pack_32_2x16_split:
        case nir_op_pack_32_4x8:
        case nir_op_pack_32_4x8_split:
        case nir_op_pack_64_2x32:
        case nir_op_pack_64_2x32_split:
        case nir_op_pack_64_4x16:
        case nir_op_unpack_32_2x16:
        case nir_op_unpack_32_2x16_split_x:
        case nir_op_unpack_32_2x16_split_y:
        case nir_op_unpack_32_4x8:
        case nir_op_unpack_64_2x32:
        case nir_op_unpack_64_2x32_split_x:
        case nir_op_unpack_64_2x32_split_y:
        case nir_op_unpack_64_4x16:
            return true;
        default:
            return false;
    }
}

bool opt_undef_phi_cycles(nir_shader *nir) {
    bool any_progress = false;
    nir_foreach_function_impl (impl, nir) {
        nir_index_ssa_defs(impl);
        const uint32_t num_defs = impl->ssa_alloc;
        if (num_defs == 0u) continue;

        std::vector<uint8_t> is_undef(num_defs, 0u);
        std::vector<nir_instr *> candidates;
        candidates.reserve(64u);

        nir_foreach_block (block, impl) {
            nir_foreach_instr (instr, block) {
                if (instr->type == nir_instr_type_undef) {
                    nir_undef_instr *u = nir_instr_as_undef(instr);
                    if (u->def.index < num_defs) is_undef[u->def.index] = 1u;
                } else if (instr->type == nir_instr_type_phi) {
                    nir_phi_instr *phi = nir_instr_as_phi(instr);
                    if (phi->def.index < num_defs && !exec_list_is_empty(&phi->srcs)) {
                        is_undef[phi->def.index] = 1u;
                        candidates.push_back(instr);
                    }
                } else if (instr->type == nir_instr_type_alu) {
                    nir_alu_instr *alu = nir_instr_as_alu(instr);
                    if (alu->def.index < num_defs && is_undef_forwarding_alu(alu->op)) {
                        is_undef[alu->def.index] = 1u;
                        candidates.push_back(instr);
                    }
                }
            }
        }

        if (candidates.empty()) continue;

        bool changed = true;
        while (changed) {
            changed = false;
            for (nir_instr *instr : candidates) {
                if (instr->type == nir_instr_type_phi) {
                    nir_phi_instr *phi = nir_instr_as_phi(instr);
                    if (!is_undef[phi->def.index]) continue;
                    nir_foreach_phi_src (src, phi) {
                        if (!src->src.ssa || src->src.ssa->index >= num_defs ||
                            !is_undef[src->src.ssa->index]) {
                            is_undef[phi->def.index] = 0u;
                            changed = true;
                            break;
                        }
                    }
                } else {
                    nir_alu_instr *alu = nir_instr_as_alu(instr);
                    if (!is_undef[alu->def.index]) continue;
                    const unsigned n = nir_op_infos[alu->op].num_inputs;
                    const unsigned start = nir_op_is_selection(alu->op) ? 1u : 0u;
                    for (unsigned i = start; i < n; ++i) {
                        nir_def *s = alu->src[i].src.ssa;
                        if (!s || s->index >= num_defs || !is_undef[s->index]) {
                            is_undef[alu->def.index] = 0u;
                            changed = true;
                            break;
                        }
                    }
                }
            }
        }

        bool impl_progress = false;
        nir_builder b = nir_builder_at(nir_before_impl(impl));
        for (nir_instr *instr : candidates) {
            nir_def *def = (instr->type == nir_instr_type_phi)
                               ? &nir_instr_as_phi(instr)->def
                               : &nir_instr_as_alu(instr)->def;
            if (!is_undef[def->index]) continue;
            b.cursor = nir_before_impl(impl);
            nir_def *u = nir_undef(&b, def->num_components, def->bit_size);
            nir_def_rewrite_uses(def, u);
            nir_instr_remove(instr);
            impl_progress = true;
        }
        if (impl_progress) {
            nir_progress(true, impl, nir_metadata_control_flow);
            any_progress = true;
        }
    }
    return any_progress;
}

"""
        it = it.replace(anchor, pass_code + anchor, 1)
        call_old = "        progress |= nir_opt_remove_phis(nir);\n        progress |= nir_opt_undef(nir);"
        call_new = "        progress |= nir_opt_remove_phis(nir);\n        progress |= opt_undef_phi_cycles(nir);\n        progress |= nir_opt_undef(nir);"
        require(call_old in it, "Expected nir_opt_remove_phis loop 1 in ir3_pipeline.cpp")
        it = it.replace(call_old, call_new, 1)
        call2_old = "                progress |= nir_opt_remove_phis(nir);\n                progress |= nir_opt_undef(nir);"
        call2_new = "                progress |= nir_opt_remove_phis(nir);\n                progress |= opt_undef_phi_cycles(nir);\n                progress |= nir_opt_undef(nir);"
        require(call2_old in it, "Expected nir_opt_remove_phis loop 2 in ir3_pipeline.cpp")
        it = it.replace(call2_old, call2_new, 1)
        ir3_path.write_text(it, encoding="utf-8")


def prepare_nativemetal_source(source: Path) -> str:
    """Checkout pinned NativeMetal commit (UniXNU/NativeMetal PR #66 + PR #69 safety guards)."""
    if (source / ".git").exists():
        try:
            if capture(["git", "-C", source, "rev-parse", "HEAD"]) == NATIVEMETAL_COMMIT:
                patch_nativemetal_source(source)
                return NATIVEMETAL_COMMIT
        except subprocess.CalledProcessError:
            pass
    if source.exists():
        shutil.rmtree(source)
    source.mkdir(parents=True, exist_ok=True)
    run(["git", "-C", source, "init", "--quiet"])
    run(["git", "-C", source, "remote", "add", "origin", NATIVEMETAL_REPO])
    run(["git", "-C", source, "fetch", "--quiet", "--depth=1", "origin", NATIVEMETAL_COMMIT])
    run(["git", "-C", source, "checkout", "--quiet", "--detach", "FETCH_HEAD"])
    actual = capture(["git", "-C", source, "rev-parse", "HEAD"])
    require(actual == NATIVEMETAL_COMMIT, f"Unexpected NativeMetal HEAD {actual}")
    patch_nativemetal_source(source)
    return actual


def ensure_compiler_venv(framework: Path) -> Path:
    """Ensure meson/Mako/PyYAML virtualenv exists under .cache/mesa-venv."""
    venv = framework / ".cache/mesa-venv"
    meson_bin = venv / "bin/meson"
    if not (venv / "bin/python").is_file():
        run([sys.executable, "-m", "venv", venv])
    if not meson_bin.is_file():
        run([venv / "bin/python", "-m", "pip", "install", "-r", framework / "scripts/requirements-adreno-compiler.txt"])
    require(meson_bin.is_file(), f"Missing meson in {venv}")
    return venv


def prepare_mesa_compiler_archives(framework: Path, mesa_src: Path, mesa_build: Path, tools: dict[str, str]) -> None:
    """Sparse-checkout pinned Mesa 85fda3b36405 and build the 11 compiler-only arm64e static archives."""
    pins_path = framework / "scripts/data/adreno-compiler-inputs.json"
    require(pins_path.is_file(), f"Missing {pins_path}")
    mesa_pin = json.loads(pins_path.read_text(encoding="utf-8"))["mesa"]
    commit = mesa_pin["commit"]
    require(commit == EXPECTED_MESA_COMMIT, f"Unexpected Mesa pin {commit} != {EXPECTED_MESA_COMMIT}")

    if mesa_src.is_dir() and all((mesa_build / rel).is_file() for rel in MESA_COMPILER_ARCHIVES):
        try:
            if (
                capture(["git", "-C", mesa_src, "rev-parse", "HEAD"]) == commit
                and all("arm64e" in capture([tools["lipo"], "-info", mesa_build / rel]) for rel in MESA_COMPILER_ARCHIVES)
            ):
                print(f"[mesa] Reusing cached arm64e Mesa compiler archives ({commit[:12]})", flush=True)
                return
        except Exception:
            pass

    repo = mesa_pin["repository"]
    mirror = mesa_pin.get("mirror")
    sparse = mesa_pin.get("sparse_directories") or []

    need_clone = True
    if (mesa_src / ".git").exists():
        try:
            if capture(["git", "-C", mesa_src, "rev-parse", "HEAD"]) == commit:
                need_clone = False
        except Exception:
            pass

    if need_clone:
        if mesa_src.exists():
            shutil.rmtree(mesa_src)
        mesa_src.mkdir(parents=True, exist_ok=True)
        run(["git", "-C", mesa_src, "init", "--quiet"])
        run(["git", "-C", mesa_src, "remote", "add", "origin", repo])
        if mirror:
            run(["git", "-C", mesa_src, "remote", "add", "mirror", mirror])
        run(["git", "-C", mesa_src, "config", "core.sparseCheckout", "true"])
        run(["git", "-C", mesa_src, "config", "extensions.partialClone", "origin"])

        build_files = ["meson.build", "meson.options", "VERSION", "include/meson.build", "bin/meson.build", "src/meson.build"]
        seen: set[str] = set()
        for d in sparse:
            parts = d.split("/")
            for i in range(1, len(parts)):
                parent = "/".join(parts[:i])
                if parent not in seen:
                    seen.add(parent)
                    build_files.append(parent + "/meson.build")
        sparse_lines = ["/" + d for d in sparse] + ["/" + f for f in dict.fromkeys(build_files)]
        (mesa_src / ".git/info/sparse-checkout").write_text("\n".join(sparse_lines) + "\n", encoding="utf-8")

        fetched = False
        for remote in ("origin", "mirror") if mirror else ("origin",):
            try:
                run(["git", "-C", mesa_src, "fetch", "--quiet", "--filter=blob:none", "--depth=1", remote, commit])
                fetched = True
                break
            except subprocess.CalledProcessError:
                print(f"[mesa] fetch from {remote} failed; trying fallback", flush=True)
        require(fetched, f"Failed to fetch pinned Mesa commit {commit}")
        run(["git", "-C", mesa_src, "checkout", "--quiet", "--detach", commit])
        run(["git", "-C", mesa_src, "read-tree", "-mu", "HEAD"])
        run(["git", "-C", mesa_src, "reset", "--quiet", "--hard", commit])

    for rel_patch in MESA_COMPILER_PATCHES:
        patch_path = framework / rel_patch
        require(patch_path.is_file(), f"Missing Mesa compiler patch: {patch_path}")
        already = subprocess.run(
            ["git", "-C", str(mesa_src), "apply", "--reverse", "--check", str(patch_path)],
            capture_output=True,
        )
        if already.returncode != 0:
            run(["git", "-C", mesa_src, "apply", "--whitespace=nowarn", patch_path])

    venv = ensure_compiler_venv(framework)
    mesa_build.mkdir(parents=True, exist_ok=True)
    flags = ["-target", TRIPLE, "-isysroot", tools["sdk"], "-fstack-protector-strong"]
    cross_file = mesa_build.parent / "mesa-compiler-macos27.cross"
    cross_file.write_text(
        "[binaries]\n"
        f"c = {tools['clang']!r}\n"
        f"cpp = {tools['clang++']!r}\n"
        f"objc = {tools['clang']!r}\n"
        f"ar = {tools['ar']!r}\n"
        f"strip = {tools['strip']!r}\n"
        "pkg-config = '/usr/bin/false'\n"
        "[host_machine]\n"
        "system = 'darwin'\n"
        "cpu_family = 'aarch64'\n"
        "cpu = 'arm64'\n"
        "endian = 'little'\n"
        "[properties]\n"
        "needs_exe_wrapper = true\n"
        "[built-in options]\n"
        + "".join(
            f"{k} = {flags!r}\n"
            for k in ("c_args", "cpp_args", "objc_args", "c_link_args", "cpp_link_args", "objc_link_args")
        ),
        encoding="utf-8",
    )

    env = {k: v for k, v in os.environ.items() if not k.startswith(("IR3_", "FD_MESA_", "NIR_", "MESA_SHADER_", "TU_"))}
    path_parts = [str(venv / "bin"), "/opt/homebrew/opt/bison/bin", "/opt/homebrew/bin", env.get("PATH", "")]
    env.update(
        PATH=":".join(p for p in path_parts if p),
        CC=tools["clang"],
        CXX=tools["clang++"],
        CFLAGS="",
        CXXFLAGS="",
        CPPFLAGS="",
        LDFLAGS="",
    )

    meson = str(venv / "bin/meson")
    ninja = find_tool("ninja", ("/opt/homebrew/bin/ninja", "/usr/local/bin/ninja"))
    require(bool(ninja), "ninja is required")

    options = [
        "-Dgallium-drivers=", "-Dvulkan-drivers=", "-Dplatforms=",
        "-Dglx=disabled", "-Degl=disabled", "-Dgbm=disabled",
        "-Dopengl=false", "-Dgles1=disabled", "-Dgles2=disabled",
        "-Dllvm=disabled", "-Dshared-glapi=disabled", "-Dxmlconfig=disabled",
        "-Dshader-cache=disabled", "-Dtools=freedreno", "-Dbuild-tests=false",
        "-Dvideo-codecs=", "-Dlibunwind=disabled", "-Dlmsensors=disabled",
        "-Dvalgrind=disabled", "-Dexpat=disabled", "-Dzstd=disabled",
        "-Dzlib=disabled", "-Dbuildtype=release", "-Db_ndebug=true",
    ]
    if not (mesa_build / "build.ninja").exists():
        run([meson, "setup", mesa_build, mesa_src, "--cross-file", cross_file, "--wrap-mode=nodownload", *options], env=env)
    else:
        run([meson, "configure", mesa_build, *options], env=env)

    jobs = str(min(6, os.cpu_count() or 4))
    run([ninja, "-C", mesa_build, f"-j{jobs}", *MESA_COMPILER_ARCHIVES], env=env)
    for rel in MESA_COMPILER_ARCHIVES:
        p = mesa_build / rel
        require(p.is_file(), f"Expected Mesa archive missing after ninja: {p}")
        info = capture([tools["lipo"], "-info", p])
        require("arm64e" in info, f"Mesa archive not arm64e: {p} ({info})")


def compile_parallel(jobs: list[tuple[list[str | Path], Path]]) -> None:
    def _one(job: tuple[list[str | Path], Path]) -> None:
        cmd, out_obj = job
        out_obj.parent.mkdir(parents=True, exist_ok=True)
        run(cmd)

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, os.cpu_count() or 4)) as pool:
        for fut in [pool.submit(_one, j) for j in jobs]:
            fut.result()


def audit_post_link_macho(exe: Path, tools: dict[str, str]) -> dict[str, list[str]]:
    """Strict arm64e and zero-Vulkan / zero-Turnip / zero-m2v Mach-O audit."""
    header = exe.read_bytes()[:16]
    magic = int.from_bytes(header[0:4], "little")
    cputype = int.from_bytes(header[4:8], "little")
    subtype = int.from_bytes(header[8:12], "little")
    require((magic, cputype, subtype & 0xffffff) == (0xfeedfacf, 0x100000c, 2), f"Expected arm64e MH_MAGIC_64: {exe}")

    dylibs = []
    for line in capture([tools["otool"], "-L", exe]).splitlines()[1:]:
        dep = line.strip().split(" (", 1)[0].strip()
        if not dep:
            continue
        dylibs.append(dep)
        low = dep.lower()
        for pat in FORBIDDEN_DYLIB_PATTERNS:
            require(pat not in low, f"Forbidden dylib linkage in NativeAdrenoMetal: {dep}")

    for sym in capture([tools["nm"], "-u", exe]).splitlines():
        name = sym.strip()
        for rx in FORBIDDEN_SYMBOL_REGEXES:
            require(not rx.search(name), f"Forbidden undefined symbol in NativeAdrenoMetal: {name}")

    return {"dylibs": dylibs}


def build_native_metal_v2(
    source: Path,
    framework: Path,
    mesa_src: Path,
    mesa_build: Path,
    out_dir: Path,
    work: Path,
) -> dict:
    tools = resolve_macos_tools(framework)
    driver_rev = prepare_nativemetal_source(source)
    prepare_mesa_compiler_archives(framework, mesa_src, mesa_build, tools)

    schema_inc = source / "schema/include"
    pm4_dir = source / "cpp/pm4-a740"
    air_dir = source / "cpp/air-to-nir"
    objc_dir = source / "objc/NativeAdrenoMetalV2"
    rust_manifest = source / "Cargo.toml"
    pac_c = objc_dir / "RustPacBoundary.c"
    mm_file = objc_dir / "NativeAdrenoMetalV2.mm"
    for p in (schema_inc, pm4_dir, air_dir, rust_manifest, pac_c, mm_file):
        require(p.exists(), f"Missing NativeMetal input: {p}")

    work.mkdir(parents=True, exist_ok=True)
    obj_dir = work / "objs"
    if obj_dir.exists():
        shutil.rmtree(obj_dir)
    obj_dir.mkdir(parents=True)

    cargo_env = dict(os.environ, RUSTC_BOOTSTRAP="1", MACOSX_DEPLOYMENT_TARGET="27.0")
    cargo_target = work / "cargo-target"
    run(
        [
            tools["cargo"], "+1.98.0", "build", "--release",
            "-Z", "build-std=std,panic_unwind",
            "--target", RUST_TRIPLE,
            "--manifest-path", rust_manifest,
            "-p", "native-metal-v2-ffi",
            "--target-dir", cargo_target,
        ],
        env=cargo_env,
    )
    rust_lib = cargo_target / RUST_TRIPLE / "release/libnative_metal_v2_ffi.a"
    require(rust_lib.is_file(), f"Missing Rust staticlib: {rust_lib}")

    rust_lib_pac = work / "libnative_metal_v2_ffi_pac.a"
    run([tools["llvm_objcopy"], *[f"--redefine-sym={a}={b}" for a, b in PAC_RENAMES.items()], rust_lib, rust_lib_pac])

    common_flags = ["-target", TRIPLE, "-isysroot", tools["sdk"], "-O2", "-g", "-DNDEBUG=1", "-fstack-protector-strong"]
    pac_obj = obj_dir / "RustPacBoundary.o"
    jobs: list[tuple[list[str | Path], Path]] = [
        ([tools["clang"], *common_flags, "-std=c11", "-Wall", "-Wextra", "-Werror", "-c", pac_c, "-o", pac_obj], pac_obj)
    ]

    pm4_inc = [
        "-I", schema_inc,
        "-I", pm4_dir / "include",
        "-isystem", pm4_dir / "third_party/mesa-registers/generated",
        "-isystem", pm4_dir / "third_party/mesa-registers",
    ]
    pm4_objs = []
    for name in PM4_SOURCES:
        src = pm4_dir / "src" / name
        obj = obj_dir / f"pm4_{src.stem}.o"
        pm4_objs.append(obj)
        jobs.append(([tools["clang++"], *common_flags, "-std=c++20", "-Wall", "-Wextra", "-Wno-missing-field-initializers", "-Werror", *pm4_inc, "-c", src, "-o", obj], obj))

    mesa_inc = [
        "-isystem", mesa_src / "include",
        "-isystem", mesa_src / "src",
        "-isystem", mesa_src / "src/compiler",
        "-isystem", mesa_src / "src/compiler/nir",
        "-isystem", mesa_src / "src/freedreno",
        "-isystem", mesa_src / "src/freedreno/common",
        "-isystem", mesa_src / "src/freedreno/ir3",
        "-isystem", mesa_build / "src",
        "-isystem", mesa_build / "src/compiler",
        "-isystem", mesa_build / "src/compiler/nir",
        "-isystem", mesa_build / "src/freedreno/ir3",
        "-isystem", mesa_build / "src/freedreno/isa",
    ]
    mesa_abi_defs = [
        "-DNM_AIR_HAS_MESA=1",
        "-DHAVE_FUNC_ATTRIBUTE_PACKED=1",
        "-DUTIL_ARCH_LITTLE_ENDIAN=1",
        "-DUTIL_ARCH_BIG_ENDIAN=0",
        "-DHAVE_PTHREAD=1",
        "-DHAVE_TIMESPEC_GET=1",
        "-DHAVE_STRUCT_TIMESPEC=1",
    ]
    air_objs = []
    for name in AIR_SOURCES:
        src = air_dir / "src" / name
        obj = obj_dir / f"air_{src.stem}.o"
        air_objs.append(obj)
        jobs.append((
            [
                tools["clang++"], *common_flags, "-std=c++20",
                "-Wall", "-Wextra", "-Wno-deprecated-declarations",
                "-Wno-c99-designator", "-Wno-nested-anon-types", "-Wno-gnu-anonymous-struct",
                *mesa_abi_defs,
                "-I", schema_inc, "-I", air_dir / "include", "-I", air_dir / "src",
                *mesa_inc, "-c", src, "-o", obj,
            ],
            obj,
        ))

    objc_compat_defs = [] if sdk_has_mtl_forward_progress_usage(tools) else ["-DMTLForwardProgressUsage=NSUInteger"]
    objc_obj = obj_dir / "NativeAdrenoMetalV2.o"
    jobs.append((
        [
            tools["clang++"], *common_flags, "-std=c++20",
            "-fno-exceptions", "-fno-objc-exceptions", "-fobjc-arc",
            "-DNM_V2_HAS_AIR_COMPILER=1", "-DNM_V2_HAS_AIR_CACHE=1", *objc_compat_defs,
            "-Wno-deprecated-declarations", "-Wno-unused-parameter", "-Wno-missing-field-initializers",
            "-I", schema_inc, "-I", pm4_dir / "include", "-isystem", pm4_dir / "third_party/mesa-registers/generated", "-I", air_dir / "include", "-I", objc_dir,
            "-x", "objective-c++", "-c", mm_file, "-o", objc_obj,
        ],
        objc_obj,
    ))

    compile_parallel(jobs)

    pm4_lib = work / "libpm4_a740.a"
    air_lib = work / "libair_to_nir.a"
    pm4_lib.unlink(missing_ok=True)
    air_lib.unlink(missing_ok=True)
    run([tools["ar"], "rcs", pm4_lib, *pm4_objs])
    run([tools["ar"], "rcs", air_lib, *air_objs])

    out_dir.mkdir(parents=True, exist_ok=True)
    out_bundle = out_dir / "NativeAdrenoMetal.bundle"
    if out_bundle.exists():
        shutil.rmtree(out_bundle)
    code_dir = out_bundle / "Contents/MacOS"
    res_dir = out_bundle / "Contents/Resources"
    code_dir.mkdir(parents=True)
    res_dir.mkdir(parents=True)
    exe = code_dir / "NativeAdrenoMetal"
    link_map = work / "NativeAdrenoMetal.map"

    run([
        tools["clang++"], *common_flags, "-std=c++20", "-bundle",
        objc_obj, pac_obj, rust_lib_pac, pm4_lib, air_lib,
        *[mesa_build / rel for rel in MESA_COMPILER_ARCHIVES],
        "-Wl,-dead_strip", f"-Wl,-map,{link_map}",
        "-lobjc", "-lc++", "-lz", "-lm",
        "-framework", "Foundation", "-framework", "CoreFoundation",
        "-framework", "Metal", "-framework", "IOSurface", "-framework", "IOKit", "-framework", "OSLog",
        "-F", f"{tools['sdk']}/System/Library/PrivateFrameworks", "-framework", "IOGPU",
        "-o", exe,
    ])

    run([sys.executable, tools["rust_pac_rewrite"], exe, link_map, rust_lib_pac.name])
    run([tools["strip"], "-x", exe])
    dsym = code_dir / "NativeAdrenoMetal.dSYM"
    if dsym.exists():
        dsym_dst = out_dir / "NativeAdrenoMetal.dSYM"
        shutil.rmtree(dsym_dst, ignore_errors=True)
        shutil.move(str(dsym), str(dsym_dst))

    (out_bundle / "Contents/Info.plist").write_bytes(plistlib.dumps(
        {
            "CFBundleIdentifier": "org.blu-sharky.NativeAdrenoMetal",
            "CFBundleExecutable": "NativeAdrenoMetal",
            "CFBundlePackageType": "BNDL",
            "CFBundleVersion": "3",
            "CFBundleShortVersionString": "3",
            "LSMinimumSystemVersion": "27.0",
            "NSPrincipalClass": "NativeAdrenoMetalDevice",
        },
        fmt=plistlib.FMT_XML,
    ))

    hygiene = audit_post_link_macho(exe, tools)
    gpu_build = {
        "backend": "native_adreno740",
        "board": "sheng",
        "chip_id": "0x43050a01",
        "driver": "NativeAdrenoMetalV2",
        "driver_rev": driver_rev,
        "target": "macos27",
        "mesa_compiler_commit": EXPECTED_MESA_COMMIT,
        "m2v_runtime": False,
        "turnip_runtime": False,
        "unsigned_executable_sha256": sha256_file(exe),
        "linked_dylibs": hygiene["dylibs"],
    }
    (res_dir / "gpu-build.json").write_text(json.dumps(gpu_build, indent=2) + "\n", encoding="utf-8")

    run([tools["codesign"], "--force", "--sign", "-", "--pagesize", "4096", "--identifier", "org.blu-sharky.NativeAdrenoMetal", out_bundle])
    run([tools["codesign"], "--verify", "--strict", out_bundle])
    sig = subprocess.run([tools["codesign"], "--display", "--verbose=4", str(out_bundle)], check=True, capture_output=True, text=True).stderr
    require(bool(re.search(r"^Page size=4096$", sig, re.M)), "Signature must use 4 KiB pages")
    cdhash_m = re.search(r"^CDHash=([0-9a-f]{40})$", sig, re.M)
    require(cdhash_m is not None, f"Could not extract CDHash from codesign output:\n{sig}")
    cdhash = cdhash_m.group(1)

    receipt = {
        **gpu_build,
        "cdhash": cdhash,
        "executable_bytes": exe.stat().st_size,
        "signed_executable_sha256": sha256_file(exe),
        "cdhashes": [cdhash],
    }
    (out_dir / "trust.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(f"PASS: NativeAdrenoMetalV2 built & audited (exe={receipt['executable_bytes']} B, CDHash={cdhash})", flush=True)
    return receipt


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source", type=Path, default=ROOT / ".cache/native-metal")
    ap.add_argument("--framework", type=Path, default=ROOT)
    ap.add_argument("--mesa-src", type=Path, default=ROOT / ".cache/mesa-compiler-src")
    ap.add_argument("--mesa-build", type=Path, default=ROOT / "build/mesa-compiler-macos27")
    ap.add_argument("--out", type=Path, default=ROOT / "build/adreno-metal-plugin-macos27")
    ap.add_argument("--work", type=Path, default=ROOT / "build/native-metal-v2-work")
    args = ap.parse_args(argv)

    build_native_metal_v2(
        source=args.source.resolve(),
        framework=args.framework.resolve(),
        mesa_src=args.mesa_src.resolve(),
        mesa_build=args.mesa_build.resolve(),
        out_dir=args.out.resolve(),
        work=args.work.resolve(),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

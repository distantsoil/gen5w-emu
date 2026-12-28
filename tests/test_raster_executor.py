"""Compare CPU and Metal fragment output using synthetic v7 submissions.

Run the optimized end-to-end timing on Apple Silicon with
`python3 tests/test_raster_executor.py --benchmark`.
"""
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
OVERLAY = ROOT / 'runtime/qemu/hw/arm'
HAS_METAL = platform.system() == 'Darwin' and platform.machine() == 'arm64'
HAS_VULKAN = platform.system() == 'Windows'
METAL_FLAGS = ('-DGEN5W_GPU_METAL', str(OVERLAY / 'gen5w-gpu-metal.m'),
               '-framework', 'Metal', '-framework', 'Foundation')


def run_raster(*flags, benchmark=False):
    sanitizers = () if benchmark else ('-fsanitize=address,undefined', '-fno-omit-frame-pointer')
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / 'raster'
        compiler = 'cc'
        if platform.system() == 'Windows':
            private = ROOT / '.build/msys64/clang64/bin/clang.exe'
            compiler = str(private) if private.is_file() else 'clang'
        includes = ('-I', str(OVERLAY))
        if platform.system() == 'Windows':
            includes += ('-I', str(ROOT / '.build/msys64/clang64/include'))
            sanitizers = ()
        subprocess.run([compiler, '-std=c11', '-O2', '-g', '-Wall', '-Wextra',
                        '-Wno-unused-parameter', '-Werror', *sanitizers, *includes,
                        str(ROOT / 'tests/gpu_raster.c'), '-o', str(binary), '-lm', *flags], check=True)
        subprocess.run([str(binary), *(['--benchmark'] if benchmark else [])], check=True)


class RasterExecutorTests(unittest.TestCase):
    def test_triangle_pixels_and_failure_atomicity(self):
        run_raster()

    @unittest.skipUnless(HAS_METAL, 'requires Apple Silicon Metal')
    def test_metal_pixels_and_fallback(self):
        run_raster(*METAL_FLAGS)

    @unittest.skipUnless(HAS_VULKAN, 'requires Windows Vulkan')
    def test_vulkan_pixels_and_fallback(self):
        subprocess.run([sys.executable, str(ROOT / 'scripts/runtime/compile_vulkan_shaders.py'),
                        str(OVERLAY / 'gen5w-gpu-vulkan-spirv.h')], check=True)
        run_raster('-DGEN5W_GPU_METAL', str(OVERLAY / 'gen5w-gpu-vulkan.c'))


if __name__ == '__main__':
    if sys.argv[1:] == ['--benchmark']:
        if HAS_METAL:
            run_raster(*METAL_FLAGS, benchmark=True)
        elif HAS_VULKAN:
            subprocess.run([sys.executable, str(ROOT / 'scripts/runtime/compile_vulkan_shaders.py'),
                            str(OVERLAY / 'gen5w-gpu-vulkan-spirv.h')], check=True)
            run_raster('-DGEN5W_GPU_METAL', str(OVERLAY / 'gen5w-gpu-vulkan.c'), benchmark=True)
        else:
            raise SystemExit('Benchmark requires Apple Silicon Metal or Windows Vulkan')
    else:
        unittest.main()

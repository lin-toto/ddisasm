"""PLT bindings must not resolve to a same-named static function."""
import ctypes
from pathlib import Path
import platform
import subprocess
import tempfile
import unittest
import gtirb


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64",
                     "requires Linux x86-64 native tools")
class ElfPltLocalNamesakeTests(unittest.TestCase):
    def test_public_plt_binding_with_local_namesake(self):
        for binding in ("globl", "weak"):
            for local_first in (True, False):
                with self.subTest(binding=binding, local_first=local_first), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    public = root / "public.s"
                    public.write_text(f'''
                        .text
                        .{binding} api
                        .type api,@function
                    api:
                        mov $7,%eax
                        ret
                        .size api,.-api
                        .globl call_api
                        .type call_api,@function
                    call_api:
                        sub $8,%rsp
                        call api@PLT
                        add $8,%rsp
                        ret
                        .size call_api,.-call_api
                        .section .note.GNU-stack,"",@progbits
                    ''')
                    local = root / "local.s"
                    local.write_text('''
                        .text
                        .local api
                        .type api,@function
                    api:
                        mov $99,%eax
                        ret
                        .size api,.-api
                        .section .note.GNU-stack,"",@progbits
                    ''')
                    original = root / "liboriginal.so"
                    sources = [local, public] if local_first else [public, local]
                    subprocess.run(["gcc", "-shared", "-fPIC", *map(str, sources), "-o", str(original)], check=True)
                    self.assertEqual(ctypes.CDLL(str(original)).call_api(), 7)
                    ir_path = root / "lift.gtirb"
                    subprocess.run(["ddisasm", str(original), "--ir", str(ir_path), "-j", "1"], check=True)
                    module = gtirb.IR.load_protobuf(ir_path).modules[0]
                    info = module.aux_data["elfSymbolInfo"].data
                    targets = [s for s in module.aux_data["symbolForwarding"].data.values() if s.name == "api"]
                    self.assertTrue(targets)
                    self.assertTrue(all(info[s][2] in ("GLOBAL", "WEAK") for s in targets))
                    rewritten = root / "librewritten.so"
                    subprocess.run(["gtirb-pprinter", "--ir", str(ir_path), "--binary", str(rewritten)], check=True)
                    self.assertEqual(ctypes.CDLL(str(rewritten)).call_api(), 7)


if __name__ == "__main__":
    unittest.main()

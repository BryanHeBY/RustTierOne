"""Unit tests for Android JNI symbol consistency verification."""

import importlib.util
from pathlib import Path
import unittest

SCRIPT_PATH = Path(__file__).resolve().parent / "android-jni-symbols.py"
SPEC = importlib.util.spec_from_file_location("android_jni_symbols", SCRIPT_PATH)
assert SPEC and SPEC.loader
jni_symbols = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(jni_symbols)


class AndroidJniSymbolsTest(unittest.TestCase):
    def test_parses_multiline_external_declarations_and_ignores_comments(self):
        source = """
        package org.rusttier.android

        // external fun ignoredComment()
        private object RustTierHostedNative {
            /* external fun ignoredBlock() */
            external fun create(owner: Any, responder: Boolean): Long
            external fun serviceEvidenceScope(
                session: Long,
                route: Long,
                network: Long,
            ): Int
        }

        internal object RustTierServiceForwardingNative {
            external fun openNetwork(
                session: Long,
                prefixes: LongArray,
            ): Long
        }
        """
        parsed = jni_symbols.parse_external_methods(source)
        self.assertEqual(
            parsed,
            {
                "RustTierHostedNative": {
                    "Java_org_rusttier_android_RustTierHostedNative_create",
                    "Java_org_rusttier_android_RustTierHostedNative_serviceEvidenceScope",
                },
                "RustTierServiceForwardingNative": {
                    "Java_org_rusttier_android_RustTierServiceForwardingNative_openNetwork",
                },
            },
        )

    def test_jni_escape_handles_underscores(self):
        self.assertEqual(
            jni_symbols.jni_symbol("org.rusttier.my_pkg", "My_Bridge", "do_work"),
            "Java_org_rusttier_my_1pkg_My_1Bridge_do_1work",
        )

    def test_parses_readelf_dyn_syms_filters_undefined_and_non_func(self):
        sample = """
Symbol table '.dynsym' contains 5 entries:
   Num:    Value          Size Type    Bind   Vis      Ndx Name
     0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND 
     1: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND __cxa_finalize@LIBC
     2: 0000000000010000    16 OBJECT  GLOBAL DEFAULT   20 some_data
     3: 0000000000020000    64 FUNC    GLOBAL DEFAULT   14 Java_org_rusttier_android_NativeVpn_create
     4: 0000000000020100    32 FUNC    WEAK   DEFAULT   14 Java_org_rusttier_android_RustTierHostedNative_stop@VERS_1
     5: 0000000000020200    32 FUNC    LOCAL  DEFAULT   14 Java_org_rusttier_android_NativeVpn_hidden
"""
        self.assertEqual(
            jni_symbols.parse_readelf_dyn_syms(sample),
            {
                "Java_org_rusttier_android_NativeVpn_create",
                "Java_org_rusttier_android_RustTierHostedNative_stop",
            },
        )

    def test_verify_symbols_hosted_and_standalone(self):
        declared = {
            "NativeVpn": {"Java_org_rusttier_android_NativeVpn_create"},
            "RustTierHostedNative": {"Java_org_rusttier_android_RustTierHostedNative_create"},
            "RustTierServiceForwardingNative": {"Java_org_rusttier_android_RustTierServiceForwardingNative_abi"},
        }
        standalone_exports = {"Java_org_rusttier_android_NativeVpn_create"}
        hosted_exports = standalone_exports | {
            "Java_org_rusttier_android_RustTierHostedNative_create",
            "Java_org_rusttier_android_RustTierServiceForwardingNative_abi",
        }
        self.assertEqual(jni_symbols.verify_symbols(standalone_exports, declared, "standalone"), [])
        self.assertEqual(jni_symbols.verify_symbols(hosted_exports, declared, "hosted"), [])

        # Hosted symbols in standalone fail.
        self.assertTrue(jni_symbols.verify_symbols(hosted_exports, declared, "standalone"))
        # Missing hosted symbol fails in hosted mode.
        self.assertTrue(jni_symbols.verify_symbols(standalone_exports, declared, "hosted"))
        # Undeclared hosted symbol fails in hosted mode.
        self.assertTrue(
            jni_symbols.verify_symbols(
                hosted_exports | {"Java_org_rusttier_android_RustTierHostedNative_extra"},
                declared,
                "hosted",
            )
        )
        # Legacy forbidden symbols fail in both modes.
        for bad in (
            "Java_org_rusttier_android_RustTierHostedNative_createFixtureDns",
            "rto_private_service_port_v1_open",
            "adbd_stopped",
        ):
            self.assertTrue(jni_symbols.verify_symbols(hosted_exports | {bad}, declared, "hosted"))
            self.assertTrue(
                jni_symbols.verify_symbols(standalone_exports | {bad}, declared, "standalone")
            )

    def test_real_repo_declarations_have_expected_counts(self):
        sdk = jni_symbols.collect_declared_symbols(jni_symbols.SDK_SRC)
        standalone = jni_symbols.collect_declared_symbols(jni_symbols.STANDALONE_SRC)
        self.assertEqual(len(sdk["RustTierHostedNative"]), 18)
        self.assertIn("Java_org_rusttier_android_RustTierHostedNative_inspectMoon", sdk["RustTierHostedNative"])
        self.assertIn("Java_org_rusttier_android_NativeVpn_inspectMoon", standalone["NativeVpn"])
        self.assertEqual(len(sdk["RustTierServiceForwardingNative"]), 9)
        self.assertEqual(len(standalone["NativeVpn"]), 15)


if __name__ == "__main__":
    unittest.main()

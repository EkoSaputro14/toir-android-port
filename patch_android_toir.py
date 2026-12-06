#!/usr/bin/env python3
"""Patch vitart-ref Android launcher & runtime config for Tales of Innocence R (PCSG00009)."""
import os
import sys

vitart = sys.argv[1] if len(sys.argv) > 1 else "vitart-ref"
java_dir = os.path.join(vitart, "android/app/src/main/java/com/luisxl/gowcollection")

def patch_file(path, replacements):
    txt = open(path, "r", encoding="utf-8").read()
    for old, new in replacements:
        assert old in txt, f"Missing target in {path}: {old!r}"
        txt = txt.replace(old, new, 1)
    open(path, "w", encoding="utf-8").write(txt)
    print("Patched", path)

# 1. AndroidManifest.xml
patch_file(os.path.join(vitart, "android/app/src/main/AndroidManifest.xml"), [
    ('android:label="God of War Collection"', 'android:label="Tales of Innocence R"'),
])

# 2. app/build.gradle.kts
patch_file(os.path.join(vitart, "android/app/build.gradle.kts"), [
    ('applicationId = "com.luisxl.gowcollection"', 'applicationId = "com.toir.vitartport"'),
])

# 3. Pastas.java -> detect Tales of Innocence R (English Patch) on SD card or internal storage
patch_file(os.path.join(java_dir, "Pastas.java"), [
    ('static final String NOME = "God of War Collection";',
     'static final String NOME = "Tales of Innocence R (English Patch)";'),
    ('        String l = n.toLowerCase(Locale.ROOT);\n        return l.startsWith("god of war collection") || l.startsWith("god_of_war_collection") || l.startsWith("godofwarcollection");',
     '        String l = n.toLowerCase(Locale.ROOT);\n        return l.startsWith("tales of innocence") || l.startsWith("tales_of_innocence") || l.equals("pcsg00009");'),
    ('    static File jogo(File raiz) { return new File(raiz, "game/PCSA00126"); }',
     '    static File jogo(File raiz) {\n        File rp = new File(raiz, "repatch/PCSG00009");\n        if (rp.isDirectory()) return rp;\n        File ap = new File(raiz, "app/PCSG00009");\n        if (ap.isDirectory()) return ap;\n        return raiz;\n    }'),
    ('''        if (!raiz.isDirectory()) return Tr.t("a pasta ") + NOME;
        File app = jogo(raiz);
        if (!new File(app, "eboot.bin").isFile() && !new File(app, "exec").isDirectory()) return "game/PCSA00126";
        // os dois jogos moram nos psarc de exec/: sem eles o jogo abre e quebra ao ler o r_perma (cópia pela metade
        // ou extração interrompida)
        for (String ps : new String[]{"gow1_psp2_SCEA.psarc", "gow2_psp2_SCEA.psarc"}) {
            File f = new File(app, "exec/" + ps);
            if (!f.isFile() || f.length() < (100L << 20)) return "game/PCSA00126/exec/" + ps;
        }
        if (!new File(raiz, "shaders").isDirectory()) return "shaders";
        if (!new File(raiz, "data").isDirectory()) return "data";
        return null;''',
     '''        if (!raiz.isDirectory()) return Tr.t("a pasta ") + NOME;
        File app = jogo(raiz);
        if (!new File(app, "toidata_release.l7c").isFile()) return "repatch/PCSG00009/toidata_release.l7c";
        return null;'''),
])

# 4. LauncherActivity.java -> point cards & libs to libvt_toi.so
patch_file(os.path.join(java_dir, "LauncherActivity.java"), [
    ('private static final String[] NOMES = {"God of War Collection", "God of War", "God of War II"};',
     'private static final String[] NOMES = {"Tales of Innocence R", "Tales of Innocence R", "Tales of Innocence R"};'),
    ('private static final String[] CURTOS = {"Collection", "God of War", "God of War II"};',
     'private static final String[] CURTOS = {"ToI-R", "ToI-R", "ToI-R"};'),
    ('private static final String[] LIBS = {"libvt_eboot.so", "libvt_gow1.so", "libvt_gow2.so"};',
     'private static final String[] LIBS = {"libvt_toi.so", "libvt_toi.so", "libvt_toi.so"};'),
])

# 5. GameActivity.java -> launch libvt_toi.so with Pastas.jogo(raiz) and writable internal dirs
patch_file(os.path.join(java_dir, "GameActivity.java"), [
    ('        if (principal == null || principal.isEmpty()) principal = libs + "/libvt_eboot.so";',
     '        if (principal == null || principal.isEmpty()) principal = libs + "/libvt_toi.so";'),
    ('''        File logs = new File(raiz, "logs");
        //noinspection ResultOfMethodCallIgnored
        logs.mkdirs();''',
     '''        File wr = getFilesDir();
        File logs = new File(wr, "logs");
        File shaders = new File(wr, "shaders");
        File dataDir = new File(wr, "data");
        logs.mkdirs(); shaders.mkdirs(); dataDir.mkdirs();'''),
    ('        nativeSetenv("VITART_SPV_DIR", new File(raiz, "shaders").getPath());',
     '        nativeSetenv("VITART_SPV_DIR", shaders.getPath());'),
    ('''        a.add("--app"); a.add(new File(raiz, "game/PCSA00126").getPath());
        a.add("--data"); a.add(new File(raiz, "data").getPath());
        a.add("--hle-vars"); a.add(extrair("link.hlevars.txt").getPath());
        a.add("--log"); a.add(new File(logs, "vitart.log").getPath());
        a.add(principal);
        a.add(libs + "/libvt_libc.so");
        a.add(libs + "/libvt_libfios2.so");''',
     '''        a.add("--app"); a.add(Pastas.jogo(raiz).getPath());
        a.add("--data"); a.add(dataDir.getPath());
        a.add("--hle-vars"); a.add(extrair("link.hlevars.txt").getPath());
        a.add("--log"); a.add("/storage/emulated/0/Download/vitart_toir.log");
        a.add(principal);'''),
])

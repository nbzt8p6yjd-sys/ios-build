import os, sys
GHIDRA = os.environ['GHIDRA_INSTALL_DIR']
import pyghidra
pyghidra.start(install_dir=GHIDRA)
from ghidra.app.decompiler import DecompInterface, DecompileOptions
from ghidra.util.task import ConsoleTaskMonitor

proj_dir = os.environ['PROJ_DIR']
proj_name = os.environ.get('PROJ_NAME', 'libmgr')
prog_path = os.environ.get('PROG_PATH', '/libmodmgr.dylib')
out_path = os.environ['OUT_PATH']

project = pyghidra.open_project(proj_dir, proj_name, create=False)
res = pyghidra.consume_program(project, prog_path)
program, consumer = res[0], res[1]

fm = program.getFunctionManager()
decomp = DecompInterface()
decomp.setOptions(DecompileOptions())
decomp.openProgram(program)
mon = ConsoleTaskMonitor()

funcs = [f for f in fm.getFunctions(True) if not f.isExternal() and not f.isThunk()]
print('total funcs:', len(funcs), flush=True)

ok = 0
with open(out_path, 'w', encoding='utf-8') as f:
    f.write('// Ghidra pseudo-C for %s (NOT re-compilable source)\n' % prog_path)
    for i, fn in enumerate(funcs):
        try:
            r = decomp.decompileFunction(fn, 45, mon)
            if r is not None and r.decompileCompleted():
                f.write('\n/* ===== %s @ %s ===== */\n' % (fn.getName(), fn.getEntryPoint()))
                f.write(r.getDecompiledFunction().getC())
                ok += 1
        except Exception as e:
            pass
        if i % 200 == 0:
            print('progress %d/%d ok=%d' % (i, len(funcs), ok), flush=True)
print('DONE decompiled=%d' % ok, flush=True)
program.release(consumer)

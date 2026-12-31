#!/usr/bin/env python3
import subprocess,sys,os
root=os.path.dirname(os.path.abspath(__file__))
raise SystemExit(subprocess.call([sys.executable,os.path.join(root,'ia/void_ia.py')]+sys.argv[1:]))

import os
import sys

# Make the project root importable so the tests can `import parser`,
# `import enrichment`, etc. without installing the package.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

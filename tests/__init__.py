"""Pruebas de Atalaya. Se lanzan con ci/pruebas.sh, dentro de un contenedor de Debian o Ubuntu.

Este fichero pone src/ al principio de sys.path: las pruebas corren con «python3 -I», que no mira PYTHONPATH.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

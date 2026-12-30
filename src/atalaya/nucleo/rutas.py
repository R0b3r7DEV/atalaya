"""Rutas de la foto en las que un usuario sin privilegios puede crear muchos ficheros (ADR 0020).

Lo que pasa ahí cuenta como una sola cosa: un aviso, un paso y un cupo de eventos recientes. Si no, cualquiera con
una cuenta podría tapar los avisos de verdad con miles de los suyos.
"""

import re

_EN_MASA = re.compile(r"(~[a-z_][a-z0-9_.-]{0,31}\$?/\.config/systemd/user|/var/spool/cron/atjobs)/.+")


def en_masa(ruta: str) -> "str | None":
    """La carpeta en la que un usuario puede crear lo que quiera, si «ruta» está dentro de una; si no, None."""
    coincide = _EN_MASA.fullmatch(ruta)
    return coincide.group(1) if coincide else None

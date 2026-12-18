# Política de Seguridad (Security Policy)

## Versiones soportadas

| Versión | Soporte de seguridad |
| ------- | -------------------- |
| `2.x`   | Soportada            |
| `1.x`   | No soportada         |

## Cómo reportar una vulnerabilidad

Por favor, **NO abras un Issue público** para reportar fallos de seguridad, elevación de privilegios indebida, inyección de comandos PowerShell/Registro o filtración de datos.

Utiliza uno de estos canales privados:

1. **GitHub Private Vulnerability Reporting** (recomendado): desde la pestaña **Security → Advisories → Report a vulnerability** de este repositorio.
2. **Correo electrónico directo:** `a2carcruzinfo@gmail.com`

### Qué incluir en el reporte
- Descripción clara del fallo y su impacto potencial.
- Pasos para reproducirlo (versión de Windows y versión de Nesasio).
- Sugerencia de mitigación si la conoces.

## Verificación de descargas

Cada Release oficial incluye un archivo `SHA256SUMS.txt`. Antes de ejecutar el paquete descargado, puedes verificar su integridad en PowerShell:

```powershell
Get-FileHash .\Nesasio-v2.0.0.zip -Algorithm SHA256
```

Compara el hash resultante con el publicado en `SHA256SUMS.txt` dentro de la Release oficial en GitHub.

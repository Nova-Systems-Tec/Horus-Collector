# Horus-Collector

## Ejecución programada con Celery

El escaneo está disponible como la tarea `horus_collector.run_scan`. Un
componente Python puede enviarla inmediatamente con `delay` o programarla para
una fecha determinada con `apply_async` y una fecha/hora con zona horaria:

```python
from datetime import datetime, timedelta, timezone

from celery_app import celery_app

resultado = celery_app.send_task(
    "horus_collector.run_scan",
    args=["cisco.com"],
    kwargs={"modules": ["dns"]},
    eta=datetime.now(timezone.utc) + timedelta(minutes=10),
)
print(resultado.id)
```

Omitir `modules` ejecuta todos los módulos disponibles. La tarea devuelve el
reporte consolidado como un diccionario y Celery conserva el resultado durante
24 horas. El elemento que la envía puede consultar el estado y resultado usando
el ID devuelto con `celery_app.AsyncResult(resultado.id)`.

### Iniciar el servicio y el worker

Desde `Horus-Backend`, inicia Redis con Docker Compose:

```powershell
docker compose up -d redis
```

Desde `Horus-Collector`, instala las dependencias e inicia el worker. En
Windows, Celery requiere el pool `solo`:

```powershell
python -m pip install -r requirements.txt
celery -A celery_app:celery_app worker --loglevel=INFO --pool=solo
```

En Linux o macOS se puede omitir `--pool=solo`. El broker y el backend de
resultados se configuran con `CELERY_BROKER_URL` y `CELERY_RESULT_BACKEND`;
ambos usan Redis local por defecto. Por ejemplo, si el worker corre dentro de
Docker Compose, configura ambas variables para usar `redis://redis:6379/0` y
`redis://redis:6379/1`, respectivamente.

Para ejecuciones periódicas, un componente con Celery Beat puede publicar la
misma tarea en su horario configurado. Para una ejecución única a una hora
elegida por otro componente, usa `eta` como en el ejemplo; utiliza una fecha
con zona horaria explícita.
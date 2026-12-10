from celery import Celery
from app.core.config import get_settings

settings = get_settings()

celery_app = Celery(
    "gray_worker",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
)


@celery_app.task(name="gray.run_scan")
def run_scan_celery(scan_id: int) -> dict:
    from app.worker.orchestrator import execute_scan
    execute_scan(scan_id)
    return {"scan_id": scan_id, "status": "processed"}

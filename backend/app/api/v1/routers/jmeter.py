"""Evidencia archivada de los planes JMeter de Cyber Soft."""
from __future__ import annotations

import os
import re
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal
from xml.etree import ElementTree

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, Field, TypeAdapter, ValidationError

from app.api.deps import CurrentUser, get_current_user

PlanCode = Literal["http", "jdbc"]
PLAN_FILES: dict[PlanCode, str] = {
    "http": "http-ml-queries.jmx",
    "jdbc": "jdbc-readonly-queries.jmx",
}
PERFORMANCE_DIR = Path(os.getenv("SOC_LITE_JMETER_DIR", str(Path(__file__).resolve().parents[5] / "performance")))
EVIDENCE_DIR = PERFORMANCE_DIR / "results" / "evidence"
PRIVATE_HEADERS = {"Cache-Control": "private, no-store"}


async def require_jmeter_admin(current: Annotated[CurrentUser, Depends(get_current_user)]) -> None:
    if "admin" not in current.roles:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "La evidencia de JMeter está reservada al Administrador")


router = APIRouter(
    prefix="/admin/jmeter",
    tags=["Rendimiento JMeter"],
    dependencies=[Depends(require_jmeter_admin)],
)


class MeasuredQuery(BaseModel):
    label: str
    samples: int
    errors: int
    error_pct: float
    throughput_samples_s: float
    mean_ms: float
    p95_ms: int
    p99_ms: int
    max_ms: int


class RunParameters(BaseModel):
    threads: int
    rampup: int
    duration: int


class RunMetadata(BaseModel):
    run_id: str = Field(pattern=r"^\d{8}T\d{9}Z-(http|jdbc)-(baseline|step1|step2)$")
    target: Literal["Http", "Jdbc"]
    stage: Literal["Baseline", "Step1", "Step2"]
    jmeter: str
    started_utc: datetime
    think_ms: int
    parameters: RunParameters


class RecordedRun(BaseModel):
    metadata: RunMetadata
    jtl_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    statistics: list[MeasuredQuery]


class PlanRequest(BaseModel):
    label: str
    statement: str


class PlanView(BaseModel):
    code: PlanCode
    filename: str
    requests: list[PlanRequest]


class JMeterOverview(BaseModel):
    plans: list[PlanView]
    runs: list[RecordedRun]


recorded_runs = TypeAdapter(list[RecordedRun])


def load_runs() -> list[RecordedRun]:
    try:
        contents = (EVIDENCE_DIR / "summary.json").read_text(encoding="utf-8-sig")
        return recorded_runs.validate_json(contents)
    except FileNotFoundError:
        return []
    except (OSError, UnicodeError, ValidationError) as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "La evidencia de JMeter no se pudo leer") from exc


def load_plan(code: PlanCode) -> PlanView:
    filename = PLAN_FILES[code]
    try:
        root = ElementTree.parse(PERFORMANCE_DIR / filename)
    except (OSError, ElementTree.ParseError) as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "No se pudo leer el plan de JMeter") from exc

    if code == "http":
        requests = [
            PlanRequest(
                label=sample.attrib["testname"],
                statement="GET " + re.sub(
                    r"\$\{__P\([^,]+,([^)]*)\)\}", r"\1",
                    sample.findtext("stringProp[@name='HTTPSampler.path']", default=""),
                ),
            )
            for sample in root.iter("HTTPSamplerProxy")
        ]
    else:
        requests = [
            PlanRequest(
                label=sample.attrib["testname"],
                statement=sample.findtext("stringProp[@name='query']", default=""),
            )
            for sample in root.iter("JDBCSampler")
        ]
    return PlanView(code=code, filename=filename, requests=requests)


def attachment(contents: bytes, media_type: str, filename: str) -> Response:
    return Response(
        contents, media_type=media_type,
        headers={**PRIVATE_HEADERS, "Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("", response_model=JMeterOverview)
def overview(response: Response) -> JMeterOverview:
    response.headers.update(PRIVATE_HEADERS)
    return JMeterOverview(plans=[load_plan(code) for code in PLAN_FILES], runs=load_runs())


@router.get("/plans/{code}")
def download_plan(code: PlanCode) -> Response:
    filename = PLAN_FILES[code]
    try:
        contents = (PERFORMANCE_DIR / filename).read_bytes()
    except OSError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Plan de JMeter no disponible") from exc
    try:
        root = ElementTree.fromstring(contents)
    except ElementTree.ParseError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "El plan de JMeter no es válido") from exc
    paths = [node for node in root.findall(".//ResultCollector/stringProp[@name='filename']") if node.text]
    if paths:
        for node in paths:
            node.text = ""
        contents = ElementTree.tostring(root, encoding="utf-8", xml_declaration=True)
    return attachment(contents, "application/xml", filename)


@router.get("/runs/{run_id}/jtl")
def download_run(run_id: str) -> Response:
    run = next((run for run in load_runs() if run.metadata.run_id == run_id), None)
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Ejecución de JMeter no encontrada")
    try:
        contents = (EVIDENCE_DIR / run.metadata.run_id / "samples.jtl").read_bytes()
    except OSError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Archivo JTL no disponible") from exc
    if sha256(contents).hexdigest() != run.jtl_sha256.lower():
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "El archivo JTL no coincide con la evidencia registrada")
    return attachment(contents, "text/csv", f"{run.metadata.run_id}.jtl")

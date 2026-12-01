"""Validación de contenido y estructura de exportaciones reales del experimento."""
from pathlib import Path
import json
from docx import Document
from openpyxl import load_workbook

root = Path(__file__).resolve().parents[1] / 'docs' / 'evidencias'
comparison = json.loads((root / 'comparacion-final.json').read_text(encoding='utf-8'))
checks = []
for run_id in comparison['comparison_run_ids']:
    data = json.loads((root / f'ejecucion-{run_id}.json').read_text(encoding='utf-8'))
    prefix = f'modelo-accesos-demo-run-{run_id}'
    doc = Document(root / f'{prefix}.docx')
    text = '\n'.join([p.text for p in doc.paragraphs] + [c.text for t in doc.tables for row in t.rows for c in row.cells])
    assert f'Ejecución {run_id}' in text and 'Prueba final' in text
    assert data['result']['dataset_sha256'] in text
    assert data['result']['test_sha256'] in text
    assert len(doc.inline_shapes) >= 1
    book = load_workbook(root / f'{prefix}.xlsx', data_only=False)
    assert 'Métricas en prueba final' in book.sheetnames
    metrics = book['Métricas en prueba final']
    for row, name in enumerate(['roc_auc', 'average_precision', 'precision', 'recall', 'specificity', 'f1', 'accuracy'], 2):
        expected = data['result']['final_evaluation']['model'][name]
        if expected is not None:
            assert abs(metrics.cell(row, 2).value - expected) < 1e-12, (run_id, name)
    assert sum(len(sheet._charts) for sheet in book) >= 2
    checks.append({'run_id': run_id, 'docx_tables': len(doc.tables), 'docx_figures': len(doc.inline_shapes), 'xlsx_sheets': book.sheetnames, 'xlsx_charts': sum(len(sheet._charts) for sheet in book), 'content': 'IDs, procedencia, huellas y métricas finales coinciden con API'})
    print(f'OK DOCX/XLSX ejecución {run_id}: tablas, curvas y valores contra API')
(root / 'validacion-exportaciones.json').write_text(json.dumps(checks, ensure_ascii=False, indent=2), encoding='utf-8')

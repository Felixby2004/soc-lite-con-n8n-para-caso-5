param([switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    if (-not (Test-Path -LiteralPath '.env')) {
        Copy-Item -LiteralPath '.env.example' -Destination '.env'
    }
    $composeArgs = @('compose', '-f', 'docker-compose.yml', '-f', 'docker-compose.demo.yml')
    & docker @composeArgs config --quiet
    if ($LASTEXITCODE -ne 0) { throw 'Configuración Compose inválida.' }
    & docker @composeArgs up -d --wait postgres
    if ($LASTEXITCODE -ne 0) { throw 'No se pudo iniciar PostgreSQL.' }
    & docker @composeArgs exec -T postgres sh -c 'psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -f /docker-entrypoint-initdb.d/03-access-monitoring.sql -f /docker-entrypoint-initdb.d/04-access-evaluation.sql -f /docker-entrypoint-initdb.d/05-access-models.sql -f /docker-entrypoint-initdb.d/06-audit-chain.sql -f /docker-entrypoint-initdb.d/07-incident-code.sql'
    if ($LASTEXITCODE -ne 0) { throw 'No se pudo actualizar la base de datos para el Caso 5.' }
    $upArgs = @('up', '-d', '--wait', '--wait-timeout', '180')
    if (-not $SkipBuild) { $upArgs += '--build' }
    & docker @composeArgs @upArgs
    if ($LASTEXITCODE -ne 0) { throw 'El despliegue falló. Consulta docker compose logs.' }
    $previousEncoding = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
        $workflowList = & docker @composeArgs exec -T n8n n8n list:workflow
        if ($LASTEXITCODE -ne 0) { throw 'No se pudieron consultar los workflows de n8n.' }
        $listed = @($workflowList | Where-Object { $_ -match '^[^|]+\|.+' })
        foreach ($file in Get-ChildItem -LiteralPath 'n8n' -Filter '*.json') {
            $workflow = Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
            if (($listed | Where-Object { ($_ -split '\|', 2)[1] -eq $workflow.name -or
                    ($_ -split '\|', 2)[0] -eq $workflow.id })) { continue }
            & docker @composeArgs exec -T n8n n8n import:workflow "--input=/workflows/$($file.Name)"
            if ($LASTEXITCODE -ne 0) { throw "No se pudo importar $($file.Name)." }
        }
    } finally { [Console]::OutputEncoding = $previousEncoding }
    Write-Host 'Cyber Soft: http://localhost:8080'
    Write-Host 'Streamlit: http://localhost:8501'
    Write-Host 'API: http://localhost:8080/docs'
    $n8nAddress = & docker @composeArgs port n8n 5678
    Write-Host "n8n: http://$n8nAddress"
    Write-Host 'Demo: admin / Admin123!'
} finally { Pop-Location }

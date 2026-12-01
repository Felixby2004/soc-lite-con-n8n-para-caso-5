[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Http','Jdbc')][string]$Target,
    [Parameter(Mandatory)][ValidateSet('Smoke','Warmup','Baseline','Step1','Step2')][string]$Stage,
    [Parameter(Mandatory)][string]$RunNote,
    [string]$LocalConfig = '',
    [string]$JMeterHome = 'C:\apache-jmeter-5.6.3\apache-jmeter-5.6.3',
    [string]$JavaHome = 'C:\Program Files\Eclipse Adoptium\jdk-25.0.0.36-hotspot',
    [switch]$AllowStep2
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..").Path
if (!$LocalConfig) { $LocalConfig = Join-Path $root 'local\config.json' }
$config = Get-Content -Raw -LiteralPath $LocalConfig | ConvertFrom-Json
$profiles = @{
    Smoke = @{threads=1; rampup=1; duration=6}
    Warmup = @{threads=1; rampup=2; duration=20}
    Baseline = @{threads=1; rampup=5; duration=30}
    Step1 = @{threads=2; rampup=10; duration=45}
    Step2 = @{threads=4; rampup=15; duration=60}
}
if ($Stage -eq 'Step2' -and !$AllowStep2) { throw 'Step2 requiere -AllowStep2 tras revisar CPU/RAM/errores de Step1' }
$p = $profiles[$Stage]
$env:JAVA_HOME = $JavaHome
$env:HEAP = '-Xms128m -Xmx384m -XX:MaxMetaspaceSize=192m'
$oldToken = $env:SOC_PERF_HTTP_TOKEN
try {
    if ($Target -eq 'Http') {
        if (!$env:SOC_PERF_HTTP_TOKEN) { throw 'Inyecte SOC_PERF_HTTP_TOKEN sólo en memoria antes de ejecutar' }
        $uri = [uri]$config.http_base_url
        if ($uri.AbsolutePath -ne '/') { throw 'http_base_url debe ser origen sin path; api_prefix separado' }
        $plan = Join-Path $root 'http-ml-queries.jmx'
        $extra = @("-Jhost=$($uri.DnsSafeHost)","-Jport=$($uri.Port)","-Jprotocol=$($uri.Scheme)","-Japi_prefix=$($config.api_prefix)","-Jscope=$($config.scope)","-Jdays=$($config.days)")
        $safe = @{origin=$config.http_base_url; api_prefix=$config.api_prefix; scope=$config.scope; days=$config.days}
    } else {
        foreach ($name in @('db_url','db_user','db_password','period_start','period_end')) { if (!$config.$name) { throw "Falta $name en configuración local" } }
        if ($config.db_url -match '(?i)([?&](user|password)=|://[^/]*@)') { throw 'No poner credenciales en db_url: use campos db_user/db_password separados' }
        $env:SOC_PERF_DB_URL = $config.db_url
        $env:SOC_PERF_DB_USER = $config.db_user
        $env:SOC_PERF_DB_PASSWORD = $config.db_password
        $plan = Join-Path $root 'jdbc-readonly-queries.jmx'
        $extra = @("-Jperiod_start=$($config.period_start)","-Jperiod_end=$($config.period_end)","-Juser.classpath=$(Join-Path $root 'lib\postgresql-42.7.14.jar')")
        $safe = @{db_url=$config.db_url; db_user=$config.db_user; period_start=$config.period_start; period_end=$config.period_end}
    }
    $id = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssfffZ') + "-$($Target.ToLower())-$($Stage.ToLower())"
    $output = Join-Path $root "results\raw\$id"
    New-Item -ItemType Directory -Path $output -Force | Out-Null
    $meta = @{
        run_id=$id; target=$Target; stage=$Stage; conditions=$RunNote; parameters=$p; think_ms=1000; max_elapsed_ms=5000
        endpoint=$safe; started_utc=(Get-Date).ToUniversalTime().ToString('o'); jmeter='5.6.3'; java_home=$JavaHome; heap=$env:HEAP
        plan_sha256=(Get-FileHash -Algorithm SHA256 $plan).Hash; host=$env:COMPUTERNAME
        os=[System.Runtime.InteropServices.RuntimeInformation]::OSDescription; logical_cpus=[Environment]::ProcessorCount
        memory_available_mb=[math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1024)
    }
    $meta | ConvertTo-Json -Depth 8 | Set-Content -Encoding utf8 (Join-Path $output 'metadata.json')
    $arguments = @('-n','-t',$plan,'-l',(Join-Path $output 'samples.jtl'),'-j',(Join-Path $output 'jmeter.log'),"-Jscenario=$Stage","-Jthreads=$($p.threads)","-Jrampup=$($p.rampup)","-Jduration=$($p.duration)",'-Jthink_ms=1000','-Jmax_elapsed_ms=5000','-Jjmeter.save.saveservice.output_format=csv','-Jjmeter.save.saveservice.print_field_names=true','-Jjmeter.save.saveservice.response_data=false','-Jjmeter.save.saveservice.response_data.on_error=false','-Jjmeter.save.saveservice.samplerData=false','-Jjmeter.save.saveservice.requestHeaders=false','-Jjmeter.save.saveservice.responseHeaders=false','-Jjmeter.save.saveservice.assertion_results_failure_message=true') + $extra
    & (Join-Path $JMeterHome 'bin\jmeter.bat') @arguments
    $exit = $LASTEXITCODE
    $meta.finished_utc=(Get-Date).ToUniversalTime().ToString('o')
    $meta.process_exit_code=$exit
    $meta | ConvertTo-Json -Depth 8 | Set-Content -Encoding utf8 (Join-Path $output 'metadata.json')
    Write-Output "RESULT_DIR=$output"
    if ($exit -ne 0) { throw "JMeter terminó con código $exit; revisar log" }
    # JMeter devuelve 0 aun con samples fallidos: revisar JTL antes del siguiente escalón.
    $rows = @(Import-Csv (Join-Path $output 'samples.jtl'))
    $failed = @($rows | Where-Object success -eq 'false')
    $targetRows = @($rows | Where-Object { $_.label -notlike 'PRECHECK_*' })
    if (!$targetRows.Count) { throw 'No hay muestras objetivo; validación fallida aunque JMeter salga 0' }
    if ($failed.Count) { throw "$($failed.Count) muestras fallidas; detener progresión y revisar JTL" }
} finally {
    $env:SOC_PERF_HTTP_TOKEN = $oldToken
    Remove-Item Env:SOC_PERF_DB_URL, Env:SOC_PERF_DB_USER, Env:SOC_PERF_DB_PASSWORD -ErrorAction SilentlyContinue
}

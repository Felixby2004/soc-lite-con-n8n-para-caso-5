"""Generate two standalone JMeter 5.6.3 plans; stdlib only. No credentials."""
from pathlib import Path
import xml.etree.ElementTree as E

ROOT = Path(__file__).resolve().parents[1]

def prop(el, name, text, kind='stringProp'):
    E.SubElement(el, kind, name=name).text = str(text)

def node(tree, tag, name, gui=None):
    el = E.SubElement(tree, tag, guiclass=gui or 'TestBeanGUI', testclass=tag, testname=name, enabled='true')
    return el, E.SubElement(tree, 'hashTree')

def js(tree, name, script, assertion=False):
    # Bundled Groovy in 5.6.3 cannot analyze Java 25 bytecode. BeanShell avoids ASM.
    tag = 'BeanShellAssertion' if assertion else 'BeanShellSampler'
    el, _ = node(tree, tag, name, 'BeanShellAssertionGui' if assertion else 'BeanShellSamplerGui')
    for key, value in [(tag+'.parameters',''),(tag+'.filename',''),(tag+'.query',script)]: prop(el,key,value)
    prop(el,tag+'.resetInterpreter','false','boolProp')

def response_code(tree):
    el,_=node(tree,'ResponseAssertion','Código 200 (sin redirecciones)','AssertionGui')
    items=E.SubElement(el,'collectionProp',name='Asserion.test_strings')
    E.SubElement(items,'stringProp',name='49586').text='200'
    prop(el,'Assertion.custom_message','Código distinto de 200')
    prop(el,'Assertion.test_field','Assertion.response_code')
    prop(el,'Assertion.assume_success','false','boolProp')
    prop(el,'Assertion.test_type','8','intProp')

def json_assert(tree,path,expected,regex=False):
    el,_=node(tree,'JSONPathAssertion','Contrato JSON '+path,'JSONPathAssertionGui')
    prop(el,'JSON_PATH',path);prop(el,'EXPECTED_VALUE',expected)
    for key,val in [('JSONVALIDATION','true'),('EXPECT_NULL','false'),('INVERT','false'),('ISREGEX','true' if regex else 'false')]:prop(el,key,val,'boolProp')

def base(title):
    root=E.Element('jmeterTestPlan',version='1.2',properties='5.0',jmeter='5.6.3')
    tree=E.SubElement(root,'hashTree')
    plan,tree=node(tree,'TestPlan',title,'TestPlanGui')
    prop(plan,'TestPlan.functional_mode','false','boolProp')
    prop(plan,'TestPlan.serialize_threadgroups','false','boolProp')
    args=E.SubElement(plan,'elementProp',name='TestPlan.user_defined_variables',elementType='Arguments',guiclass='ArgumentsPanel',testclass='Arguments',testname='Variables',enabled='true')
    E.SubElement(args,'collectionProp',name='Arguments.arguments')
    prop(plan,'TestPlan.comments','Sólo entorno autorizado. Secretos desde entorno. Ejecutar un escenario por proceso. Pacing 1000 ms por sample; sin listeners GUI.')
    return root,tree

def group(tree, setup=False):
    tag='SetupThreadGroup' if setup else 'ThreadGroup'
    el,sub=node(tree,tag,'Validación previa' if setup else '${__P(scenario,baseline)}','SetupThreadGroupGui' if setup else 'ThreadGroupGui')
    prop(el,'ThreadGroup.on_sample_error','stoptest' if setup else 'stopthread')
    loop=E.SubElement(el,'elementProp',name='ThreadGroup.main_controller',elementType='LoopController',guiclass='LoopControlPanel',testclass='LoopController',testname='Bucle',enabled='true')
    prop(loop,'LoopController.continue_forever','false','boolProp')
    prop(loop,'LoopController.loops','1' if setup else '-1')
    prop(el,'ThreadGroup.num_threads','1' if setup else '${__P(threads,1)}')
    prop(el,'ThreadGroup.ramp_time','1' if setup else '${__P(rampup,5)}')
    prop(el,'ThreadGroup.scheduler','false' if setup else 'true','boolProp')
    prop(el,'ThreadGroup.duration','' if setup else '${__P(duration,30)}')
    prop(el,'ThreadGroup.delay','0')
    return sub

def timer(tree):
    el,_=node(tree,'ConstantTimer','Pausa de 1000 ms por consulta','ConstantTimerGui')
    prop(el,'ConstantTimer.delay','${__P(think_ms,1000)}')

def duration(tree):
    el,_=node(tree,'DurationAssertion','Límite provisional 5000 ms','DurationAssertionGui')
    prop(el,'DurationAssertion.duration','${__P(max_elapsed_ms,5000)}')

def save(root,name):
    E.indent(root,space='  ')
    E.ElementTree(root).write(ROOT/name,encoding='UTF-8',xml_declaration=True)

root,tree=base('Cyber Soft · HTTP consultas ML')
setup=group(tree,True)
js(setup,'PRECHECK_HTTP',"""if (System.getenv("SOC_PERF_HTTP_TOKEN") == null || System.getenv("SOC_PERF_HTTP_TOKEN").length() == 0) throw new IllegalStateException("Falta SOC_PERF_HTTP_TOKEN; no hay login bajo carga");
if (!("http".equals(props.getProperty("protocol","http")) || "https".equals(props.getProperty("protocol","http")))) throw new IllegalStateException("Protocolo inválido");""")
g=group(tree)
timer(g)
h,ht=node(g,'HeaderManager','Bearer externo','HeaderPanel')
c=E.SubElement(h,'collectionProp',name='HeaderManager.headers')
for key,value in [('Authorization','Bearer ${__BeanShell(System.getenv("SOC_PERF_HTTP_TOKEN"))}'),('Accept','application/json')]:
    x=E.SubElement(c,'elementProp',name='',elementType='Header');prop(x,'Header.name',key);prop(x,'Header.value',value)
for label,path,check in [
    ('HTTP_ML_dataset','/dataset?scope=${__P(scope,demo)}&days=${__P(days,90)}',"data instanceof Map && data.containsKey('scope') && data.containsKey('total_events') && data.scope == props.getProperty('scope','demo')"),
    ('HTTP_ML_runs','/runs','data instanceof List && data.every { it instanceof Map && it.containsKey(\'id\') && it.containsKey(\'status\') }'),
    ('HTTP_ML_methodology','/methodology',"data instanceof Map && !data.isEmpty()")]:
    el,sub=node(g,'HTTPSamplerProxy',label,'HttpTestSampleGui')
    args=E.SubElement(el,'elementProp',name='HTTPsampler.Arguments',elementType='Arguments',guiclass='HTTPArgumentsPanel',testclass='Arguments',testname='Argumentos',enabled='true');E.SubElement(args,'collectionProp',name='Arguments.arguments')
    for key,val in [('HTTPSampler.domain','${__P(host,localhost)}'),('HTTPSampler.port','${__P(port,8080)}'),('HTTPSampler.protocol','${__P(protocol,http)}'),('HTTPSampler.path','${__P(api_prefix,/api/v1)}/access/models'+path),('HTTPSampler.method','GET'),('HTTPSampler.connect_timeout','3000'),('HTTPSampler.response_timeout','10000'),('HTTPSampler.implementation','HttpClient4')]:prop(el,key,val)
    for key,val in [('HTTPSampler.follow_redirects','false'),('HTTPSampler.auto_redirects','false'),('HTTPSampler.use_keepalive','true'),('HTTPSampler.DO_MULTIPART_POST','false')]:prop(el,key,val,'boolProp')
    response_code(sub)
    if label == 'HTTP_ML_dataset':
        json_assert(sub,'$.scope','${__P(scope,demo)}')
        json_assert(sub,'$.total_events','[0-9]+',True)
    elif label == 'HTTP_ML_runs':
        json_assert(sub,'$','(?s)\\[.*\\]',True)
    else:
        json_assert(sub,'$','(?s)\\{.+\\}',True)
        json_assert(sub,'$.feature_version','${__P(feature_version,auth-features-v2-point-in-time)}')
        json_assert(sub,'$.models.length()','3')
    duration(sub)
save(root,'http-ml-queries.jmx')

root,tree=base('Cyber Soft · JDBC lecturas PostgreSQL')
setup=group(tree,True)
js(setup,'PRECHECK_JDBC',"""String[] names = {"SOC_PERF_DB_URL", "SOC_PERF_DB_USER", "SOC_PERF_DB_PASSWORD"};
for (int i=0; i<names.length; i++) { if (System.getenv(names[i]) == null || System.getenv(names[i]).length() == 0) throw new IllegalStateException("Falta "+names[i]); }
Class.forName("org.postgresql.Driver");
java.sql.Connection c = java.sql.DriverManager.getConnection(System.getenv("SOC_PERF_DB_URL"),System.getenv("SOC_PERF_DB_USER"),System.getenv("SOC_PERF_DB_PASSWORD"));
try {
 java.sql.ResultSet r = c.createStatement().executeQuery("SELECT current_user, current_setting('default_transaction_read_only'), current_setting('statement_timeout'), (SELECT count(*) FROM pg_class t JOIN pg_namespace n ON n.oid=t.relnamespace WHERE n.nspname='soclite' AND t.relkind IN ('r','p') AND (has_table_privilege(current_user,t.oid,'INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(current_user,t.oid,'UPDATE')))");
 r.next();
 if (!r.getString(1).equals(System.getenv("SOC_PERF_DB_USER")) || !r.getString(2).equals("on") || r.getInt(4) != 0) throw new IllegalStateException("La sesión JDBC no cumple usuario/lectura/permisos esperados");
 log.info("Verified JDBC role read_only=on and no business-table DML privileges; statement_timeout="+r.getString(3));
} finally { c.close(); }
""")
db,_=node(tree,'JDBCDataSource','PostgreSQL rol de lectura')
for key,val in [('dataSource','pgReadOnly'),('dbUrl','${__BeanShell(System.getenv("SOC_PERF_DB_URL"))}'),('driver','org.postgresql.Driver'),('username','${__BeanShell(System.getenv("SOC_PERF_DB_USER"))}'),('password','${__BeanShell(System.getenv("SOC_PERF_DB_PASSWORD"))}'),('poolMax','0'),('timeout','3000'),('trimInterval','60000'),('connectionAge','5000'),('checkQuery','SELECT 1'),('transactionIsolation','TRANSACTION_READ_COMMITTED'),('initQuery','SET default_transaction_read_only = on'),('connectionProperties','ApplicationName=soclite-jmeter-ro')]:prop(db,key,val)
for key,val in [('autocommit','true'),('keepAlive','true'),('preinit','false')]:prop(db,key,val,'boolProp')
g=group(tree);timer(g)
queries=[
 ('JDBC_ML_runs',"SELECT id, created_at, status, configuration->>'scope' AS scope, configuration->>'algorithm' AS algorithm FROM soclite.access_model_runs ORDER BY id DESC LIMIT 40",'', ''),
 ('JDBC_access_period',"SELECT id, occurred_at, source, outcome, network, score FROM soclite.access_logs WHERE occurred_at >= CAST(? AS timestamptz) AND occurred_at < CAST(? AS timestamptz) ORDER BY occurred_at DESC, id DESC LIMIT 100",'${__P(period_start,2026-01-01T00:00:00Z)},${__P(period_end,2027-01-01T00:00:00Z)}','VARCHAR,VARCHAR')]
for label,query,args,types in queries:
    el,sub=node(g,'JDBCSampler',label)
    for key,val in [('dataSource','pgReadOnly'),('query',query),('queryArguments',args),('queryArgumentsTypes',types),('queryType','Prepared Select Statement'),('queryTimeout','5'),('resultSetHandler','Store as String'),('resultVariable','jdbcRows'),('variableNames','')]:prop(el,key,val)
    response_code(sub)
    js(sub,'Resultado de lectura válido (vacío admitido)',"""Object rows = vars.getObject("jdbcRows");
if (!prev.isSuccessful() || !(rows instanceof java.util.List)) {
 Failure = true; FailureMessage = "Consulta fallida o ResultSet ausente";
} else if (((java.util.List) rows).size() > (prev.getSampleLabel().equals("JDBC_ML_runs") ? 40 : 100)) {
 Failure = true; FailureMessage = "Se excedió LIMIT esperado";
}""",True)
    duration(sub)
save(root,'jdbc-readonly-queries.jmx')
print('Generated HTTP/JDBC plans')

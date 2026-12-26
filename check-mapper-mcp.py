"""Check the registered mapper transport, shared clients, guarded drafts and an optional export job."""
import argparse,asyncio,contextlib,hashlib,json,pathlib,time,uuid
import ws_paths
import httpx2
from mcp import Client
from mcp.client.stdio import StdioServerParameters
from mcp.client.streamable_http import streamable_http_client
from diffzilla_mcp.schemas import TOOLS
ROOT=ws_paths.ROOT
HOST_CONFIG=ws_paths.tool_root('diffzilla')/'host'/'mcp-host.json'  # rendered by render-mcp-config.py
def check_catalog(rows):
 names=[row['name'] for row in rows];actual=set(names);expected=set(TOOLS)
 assert len(names)==len(actual),'Duplicate mapper tool names'
 missing=expected-actual;unexpected=actual-expected
 assert not missing and not unexpected,{'missing_tools':sorted(missing),'unexpected_tools':sorted(unexpected)}
def stdio_registration():
 workspace=ROOT/'.mcp.json'
 registry=json.loads(workspace.read_text(encoding='utf-8')).get('mcpServers',{}) if workspace.is_file() else {}
 if 'diffzilla' in registry:return registry['diffzilla'],'workspace-mcp-json'
 raise ValueError('No diffzilla stdio server in the workspace .mcp.json')
@contextlib.asynccontextmanager
async def connection(http=False):
 if http:
  config=json.loads(HOST_CONFIG.read_text(encoding='utf-8'));token=pathlib.Path(config['token_file']).read_text().strip()
  async with httpx2.AsyncClient(headers={'Authorization':'Bearer '+token},trust_env=False,timeout=httpx2.Timeout(20,read=90)) as h:
   async with Client(streamable_http_client('http://127.0.0.1:'+str(config['port'])+'/mcp',http_client=h),cache=None) as c:yield c
 else:
  server,registration=stdio_registration()
  async with Client(StdioServerParameters(command=server['command'],args=server['args']),read_timeout_seconds=90,cache=None) as c:yield c
async def call(c,name,args=None):
 result=(await c.call_tool('diffzilla_'+name.replace('.','_'),args or {})).model_dump(mode='json',by_alias=True)
 structured=result.get('structuredContent')
 if not structured or not structured.get('ok'):raise RuntimeError(json.dumps(result))
 return structured['result']
async def wait_job(c,job):
 deadline=time.monotonic()+60
 while True:
  status=await call(c,'job.status',{'job':job})
  if status['state'] in ('completed','failed','cancelled','interrupted','unknown'):
   assert status['state']=='completed',status
   return status
  if time.monotonic()>deadline:raise TimeoutError('MCP job still running; inspect job '+job)
  await asyncio.sleep(0.2)
async def run(http=False,export=False):
 out=ws_paths.scratch('mcp-install');out.mkdir(parents=True,exist_ok=True)
 async with connection(http) as a,connection(http) as b:
  catalog=await a.list_tools(cache_mode='bypass');rows=[t.model_dump(mode='json',by_alias=True) for t in catalog.tools]
  check_catalog(rows)
  (out/'catalog.json').write_text(json.dumps(rows,indent=2)+'\n',encoding='utf-8')
  caps=await call(a,'service.capabilities')
  args={'path':str(ws_paths.project()),'image':str(ws_paths.image())}
  first,second=await asyncio.gather(call(a,'project.open',args),call(b,'project.open',args))
  digest=first['snapshot']['digest'];assert digest==second['snapshot']['digest']
  assert digest==json.loads(ws_paths.config('reference_selector').read_text())['project_snapshot_digest']
  snapshot=first['snapshot']['snapshot'];view=await call(a,'view.open',{'snapshot':snapshot})
  module=(await call(a,'catalog.query',{'ctx':{'view':view['view']},'catalog':'module','query':{'name':'moviecode/gametime'},'page':{'limit':4}}))['entries'][0]
  draft=await call(a,'draft.begin',{'snapshot':snapshot})
  sid=(await call(a,'catalog.query',{'ctx':{'view':view['view']},'catalog':'symbol','query':{'name':'??0GameTimeClass@@QAE@XZ'},'page':{'limit':1}}))['entries'][0]['id']
  await call(a,'draft.apply',{'draft':draft['draft'],'generation':draft['generation'],'description':'MCP installation dry-run; discard without publication','operations':[{'op':'symbol','id':sid,'display_name':'MCP installation probe (discarded)'}]})
  info=await call(a,'draft.info',{'draft':draft['draft']})
  guarded={'draft':draft['draft'],'generation':info['generation']}
  preview=await call(a,'draft.preview',{**guarded,'description':'MCP installation dry-run; not committed'})
  check=await call(a,'draft.check',{**guarded,'module_id':module['id']})
  await call(a,'draft.discard',guarded)
  result={'transport':'http' if http else 'configured-stdio','stdio_registration':None if http else stdio_registration()[1],'tools':len(rows),'two_clients_open_same_project':True,'mapping_digest':digest,'guarded_draft_apply_preview_check_discard':True,'draft_check':check,'export':None}
  if export:
   package=out/('gametime-'+uuid.uuid4().hex[:12]);rebuilt=ws_paths.native_root()/'objects/code/moviecode/gametime.obj'
   job=await call(a,'job.start',{'kind':'export','snapshot':snapshot,'module_id':module['id'],'output':str(package),'rebuilt':str(rebuilt)})
   status=await wait_job(a,job['job']);assert status['publication']=='published',status
   target=package/'objects/moviecode/gametime.obj';assert target.is_file()
   result['export']={'export_job':status,'package':str(package)}
   await call(a,'job.close',{'job':job['job']})
  refreshed=await call(b,'project.refresh',{'project':second['project']})
  assert refreshed['digest']==digest if 'digest' in refreshed else refreshed['snapshot']['digest']==digest
  await call(a,'view.close',{'view':view['view']})
  await call(a,'snapshot.close',{'snapshot':snapshot})
  await call(b,'snapshot.close',{'snapshot':second['snapshot']['snapshot']})
  await asyncio.gather(call(a,'project.close',{'project':first['project']}),call(b,'project.close',{'project':second['project']}))
  (out/('verification-'+result['transport']+'.json')).write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
  print(json.dumps({k:v for k,v in result.items() if k not in ('draft_check','export')},ensure_ascii=False))
  if export:print(json.dumps({'export_completed':True,'package':str(package)}))
def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--http',action='store_true');ap.add_argument('--export',action='store_true');args=ap.parse_args();asyncio.run(run(args.http,args.export))
if __name__=='__main__':main()

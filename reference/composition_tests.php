<?php
declare(strict_types=1);
require __DIR__.'/Composition.php';
final class FakeStore implements WebStore {
 public int $writes=0;public bool $broken=false;
 public array $u=['username'=>'lab_admin','role'=>'ADMIN','active'=>1,'auth_version'=>1];
 public function login(mixed $name,mixed $password,int $now):array{return $name===$this->u['username']&&$password==='synthetic-test-only'?[200,['principal'=>accountPrincipal($this->u)]]:[401,['error'=>'Invalid credentials']];}
 public function account(string $name):?array{return $name===$this->u['username']?$this->u:null;}
 public function read(array $identity,?string $id):?array{return $id===null?[['id'=>'201']]:($id==='201'?['id'=>'201']:null);}
 public function write(array $session,array $account,int $now,array $input):array{++$this->writes;if($this->broken)throw new RuntimeException('synthetic error');return ['result_id'=>'2','replayed'=>false];}
}
$n=0;function ck(bool $ok,string $label):void{global $n;if(!$ok)throw new RuntimeException($label);++$n;echo "[PASS] $label\n";}
$db=new FakeStore();$session=[];$now=100000;$rot=0;$destroy=0;
$call=function($method,$route,$input=[],$id=null,$csrf='')use($db,&$session,&$rot,&$destroy,$now){return Routes::run($db,$session,$method,$route,$input,$id,$csrf,$now,function()use(&$rot){++$rot;},function()use(&$destroy){++$destroy;});};
ck($call('GET','session')[0]===401,'anonymous session denied');
ck($call('POST','login',['username'=>'lab_admin','password'=>'wrong'])[0]===401,'wrong credentials rejected');
ck($call('POST','login',['username'=>'lab_admin','password'=>'synthetic-test-only','role'=>'ADMIN'])[0]===422,'login role injection denied');
ck($call('POST','login',['username'=>'lab_admin','password'=>'synthetic-test-only'])[0]===200&&$rot===1,'login rotates session');
$csrf=$session['csrf'];ck(strlen($csrf)===64&&$call('GET','session')[1]['role']==='ADMIN','session server role');
ck($call('GET','incidents')[1]['incidents']===[['id'=>'201']],'queue route');
ck($call('GET','incident',[],'201')[1]['incident']['id']==='201','detail route');
ck($call('GET','incident',[],'202')[0]===404,'missing incident denied');
ck($call('GET','incident',[],'1 OR 1')[0]===422,'invalid incident identity denied');
$note=['operation'=>'note','incidentId'=>'201','requestId'=>str_repeat('a',32),'content'=>'Synthetic note'];
ck($call('POST','mutate',$note)[0]===403&&$db->writes===0,'csrf denied before dispatch');
ck($call('POST','mutate',$note+['actorId'=>'101'],null,$csrf)[0]===422&&$db->writes===0,'actor injection blocked');
ck($call('POST','mutate',$note,null,$csrf)===[200,['result_id'=>'2','replayed'=>false]]&&$db->writes===1,'valid note dispatch');
$db->broken=true;ck($call('POST','mutate',$note,null,$csrf)[0]===503&&$db->writes===2,'unknown outcome no automatic retry');$db->broken=false;
$db->u['auth_version']=2;ck($call('GET','session')[0]===401&&$session===[],'auth version invalidation');
$db->u=['username'=>'lab_auditor','role'=>'AUDITOR','active'=>1,'auth_version'=>1];$call('POST','login',['username'=>'lab_auditor','password'=>'synthetic-test-only']);$csrf=$session['csrf'];
ck($call('POST','mutate',$note,null,$csrf)[0]===403&&$db->writes===2,'auditor write denial');
ck($call('POST','logout',[],null,$csrf)[0]===200&&$session===[]&&$destroy===1,'logout destroys session');
$a=[['assignment_id'=>'301','analyst_id'=>'102','unassigned_at'=>null],['assignment_id'=>'302','analyst_id'=>'103','unassigned_at'=>'2026-12-08']];
ck(Projection::notesAllowed(['id'=>'101','role'=>'ADMIN'],$a),'admin notes allowed');
ck(Projection::notesAllowed(['id'=>'102','role'=>'SOC_ANALYST'],$a),'assigned analyst notes allowed');
ck(!Projection::notesAllowed(['id'=>'103','role'=>'SOC_ANALYST'],$a),'ended assignment denied');
ck(!Projection::notesAllowed(['id'=>'104','role'=>'AUDITOR'],$a),'auditor note body denied');
$r=Projection::caseRow(['incident_id'=>201,'title'=>'Synthetic','status'=>'OPEN','severity'=>'HIGH','updated_at'=>'2026-12-08 10:57:08.695624'],$a);
ck($r['id']==='201'&&$r['version']==='2026-12-08 10:57:08.695624'&&$r['assignments']===[['id'=>'301','analystId'=>'102']],'exact timestamp and active assignment identities');
ck(!array_key_exists('notes',$r)&&!array_key_exists('password_hash',$r),'queue projection excludes note and credential data');
$db->u=['username'=>'lab_admin','role'=>'ADMIN','active'=>1,'auth_version'=>1];$call('POST','login',['username'=>'lab_admin','password'=>'synthetic-test-only']);$csrf=$session['csrf'];
foreach(['transition','close','severity','assign','end'] as $op)ck($call('POST','mutate',['operation'=>$op],null,$csrf)[0]===403&&$db->writes===2,'nonledger operation denied: '.$op);
echo "COMPOSITION CONTRACT TESTS $n/27\n";
if($n!==27)exit(1);

<?php
declare(strict_types=1);
require_once __DIR__.'/Composition.php';
use CyberShield\WebBridge\Gateway;
final class NormalizedStore implements WebStore {
 public function __construct(private readonly Closure $open,private readonly Gateway $gateway){}
 private function rows(PDO $p,string $sql,array $args=[]):array{$q=$p->prepare($sql);try{$q->execute($args);return $q->fetchAll(PDO::FETCH_ASSOC);}finally{$q->closeCursor();}}
 private function tx(PDO $p,Closure $fn):mixed{$p->beginTransaction();try{$v=$fn();$p->commit();return $v;}catch(Throwable $e){if($p->inTransaction())$p->rollBack();throw $e;}}
 private function user(PDO $p,string $name,bool $lock=false):?array{$r=$this->rows($p,'SELECT username,password_hash,role,active,auth_version FROM web_users WHERE username=?'.($lock?' FOR SHARE':''),[$name]);if(count($r)!==1)return null;$u=$r[0];$u['active']=(int)$u['active'];$u['auth_version']=(int)$u['auth_version'];return $u;}
 public function account(string $name):?array{return $this->user(($this->open)(),$name);}
 public function login(mixed $name,mixed $password,int $now):array{$p=($this->open)();return $this->tx($p,function()use($p,$name,$password,$now){$r=$this->rows($p,'SELECT failures,window_end FROM login_gate WHERE gate_id=1 FOR UPDATE');if(count($r)!==1)throw new RuntimeException('Missing login gate');$count=(int)$r[0]['failures'];$until=(int)$r[0]['window_end'];if(!attemptAllowed($count,$until,$now))return [429,['error'=>'Login temporarily limited']];if($until<=$now){$count=0;$until=$now+60;}$u=usernameValid($name)?$this->user($p,$name,true):null;$principal=authenticate($u,$password);if(!$principal){$this->rows($p,'UPDATE login_gate SET failures=?,window_end=? WHERE gate_id=1',[$count+1,$until]);return [401,['error'=>'Invalid credentials']];}return [200,['principal'=>$principal]];});}
 public function read(array $identity,?string $id):?array{$p=($this->open)();$p->exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');$p->exec('SET TRANSACTION READ ONLY');return $this->tx($p,function()use($p,$identity,$id){
  $u=$this->rows($p,'SELECT u.status,r.role_code FROM users u JOIN user_roles ur ON ur.user_id=u.user_id JOIN roles r ON r.role_id=ur.role_id WHERE u.user_id=?',[$identity['id']]);if(count($u)!==1||$u[0]['status']!=='ACTIVE'||$u[0]['role_code']!==$identity['role'])throw new RuntimeException('Current normalized authority denied');
  $sql="SELECT incident_id,title,status,severity,DATE_FORMAT(updated_at,'%Y-%m-%d %H:%i:%s.%f') AS updated_at FROM incidents";
  $rs=$this->rows($p,$sql.($id===null?' ORDER BY incident_id LIMIT 101':' WHERE incident_id=?'),$id===null?[]:[$id]);if(count($rs)>100)throw new RuntimeException('Read bound exceeded');$out=[];
  foreach($rs as $r){$caseId=(string)$r['incident_id'];$a=$this->rows($p,'SELECT assignment_id,analyst_id,unassigned_at FROM incident_assignments WHERE incident_id=? ORDER BY assignment_id LIMIT 101',[$caseId]);if(count($a)>100)throw new RuntimeException('Assignment bound exceeded');$c=Projection::caseRow($r,$a);
   if($id!==null){$t=$this->rows($p,'SELECT event_description FROM incident_timeline WHERE incident_id=? ORDER BY event_id LIMIT 501',[$caseId]);if(count($t)>500)throw new RuntimeException('Timeline bound exceeded');$c['timeline']=array_column($t,'event_description');if(Projection::notesAllowed($identity,$a)){$n=$this->rows($p,'SELECT author_id,content FROM incident_notes WHERE incident_id=? ORDER BY note_id LIMIT 501',[$caseId]);if(count($n)>500)throw new RuntimeException('Note bound exceeded');$c['notes']=array_map(fn($x)=>['author'=>'User '.(string)$x['author_id'],'content'=>$x['content']],$n);}}
   $out[]=$c;
  }return $id===null?$out:($out[0]??null);
 });}
 public function write(array $session,array $account,int $now,array $input):array{return $this->gateway->execute($session,$account,$now,$input);}
}

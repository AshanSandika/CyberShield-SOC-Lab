<?php
declare(strict_types=1);
require_once __DIR__.'/auth.php';
require_once __DIR__.'/KernelBridge.php';
use CyberShield\WebBridge\{Identity,Command,Gateway};

interface WebStore {
 public function login(mixed $name,mixed $password,int $now):array;
 public function account(string $name):?array;
 public function read(array $identity,?string $id):?array;
 public function write(array $session,array $account,int $now,array $input):array;
}
/** The route layer never accepts actor or role supplied by the browser. */
final class Routes {
 public static function run(WebStore $db,array &$session,string $method,string $route,array $input,?string $id,string $csrf,int $now,Closure $rotate,Closure $destroy):array {
  if($method==='POST'&&$route==='login'){
   if(count($input)!==2||!array_key_exists('username',$input)||!array_key_exists('password',$input))return [422,['error'=>'Invalid login fields']];
   $r=$db->login($input['username'],$input['password'],$now);if($r[0]!==200)return $r;
   $rotate();$session=['principal'=>$r[1]['principal'],'issued'=>$now,'last'=>$now,'csrf'=>bin2hex(random_bytes(32))];return [200,['role'=>$session['principal']['role'],'csrf'=>$session['csrf']]];
  }
  $name=$session['principal']['username']??null;$u=usernameValid($name)?$db->account($name):null;
  try{$identity=Identity::resolve($session,$u,$now);}catch(RuntimeException){$session=[];return [401,['error'=>'Sign-in required']];}
  if($method==='POST'&&(!is_string($session['csrf']??null)||!hash_equals($session['csrf'],$csrf)))return [403,['error'=>'CSRF rejected']];
  $session['last']=$now;
  if($method==='POST'&&$route==='logout'){$session=[];$destroy();return [200,['ok'=>true]];}
  if($method==='GET'&&$route==='session')return [200,['role'=>$identity['role'],'csrf'=>$session['csrf']]];
  if($method==='GET'&&in_array($route,['incidents','incident'],true)){
   if($route==='incident'&&($id===null||!preg_match('/\A[1-9][0-9]{0,18}\z/D',$id)))return [422,['error'=>'Invalid incident']];
   $data=$db->read($identity,$route==='incident'?$id:null);return $data===null?[404,['error'=>'Incident not found']]:[200,[$route==='incident'?'incident':'incidents'=>$data]];
  }
  if($method==='POST'&&$route==='mutate'){
   if(($input['operation']??null)!=='note')return [403,['error'=>'Only durable note writes are enabled']];
   try{Command::parse($input,$identity['role']);}catch(InvalidArgumentException){return [422,['error'=>'Invalid command']];}catch(RuntimeException){return [403,['error'=>'Operation denied']];}
   try{return [200,$db->write($session,$u,$now,$input)];}catch(Throwable){return [503,['error'=>'Operation rejected or outcome uncertain. Reconcile before retrying.']];}
  }
  return [404,['error'=>'Route not found']];
 }
}
/** Pure read projection. Do not retrieve note bodies unless this predicate allows it. */
final class Projection {
 public static function notesAllowed(array $identity,array $assignments):bool {
  if($identity['role']==='ADMIN')return true;
  if($identity['role']!=='SOC_ANALYST')return false;
  foreach($assignments as $a)if((string)$a['analyst_id']===$identity['id']&&$a['unassigned_at']===null)return true;
  return false;
 }
 public static function caseRow(array $r,array $assignments=[]):array {
  return ['id'=>(string)$r['incident_id'],'title'=>$r['title'],'status'=>$r['status'],'severity'=>$r['severity'],'version'=>$r['updated_at'],'assignments'=>array_values(array_map(fn($a)=>['id'=>(string)$a['assignment_id'],'analystId'=>(string)$a['analyst_id']],array_filter($assignments,fn($a)=>$a['unassigned_at']===null)))];
 }
}

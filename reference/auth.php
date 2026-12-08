<?php
declare(strict_types=1);
const ROLES=['ADMIN','SOC_ANALYST','AUDITOR'];
function usernameValid(mixed $x):bool{return is_string($x)&&preg_match('/\A[a-z][a-z0-9_]{2,31}\z/D',$x)===1;}
function passwordValid(mixed $x):bool{return is_string($x)&&strlen($x)>=12&&strlen($x)<=72&&!str_contains($x,"\0");}
function accountPrincipal(?array $u):?array {if(!$u||($u['active']??null)!==1||!usernameValid($u['username']??null)||!in_array($u['role']??null,ROLES,true)||!is_int($u['auth_version']??null))return null;return ['username'=>$u['username'],'role'=>$u['role'],'auth_version'=>$u['auth_version']];}
function authenticate(?array $u,mixed $password):?array {if(!passwordValid($password))return null; $hash=$u['password_hash']??'$2y$12$C6UzMDM.H6dfI/f/IKcEe.4mJtBFO6fJMvRsM7cPMebN2oENt/J.G';$ok=password_verify($password,$hash);return $ok?accountPrincipal($u):null;}
function sessionPrincipal(array $session,?array $u,int $now):?array {$p=accountPrincipal($u);if(!$p||!isset($session['principal'],$session['issued'],$session['last'],$session['csrf'])||!is_int($session['issued'])||!is_int($session['last'])||$session['issued']>$now||$session['last']>$now||$now-$session['issued']>=28800||$now-$session['last']>=1800||$session['principal']!==$p)return null;return $p;}
function attemptAllowed(int $count,int $until,int $now):bool{return $until<=$now||$count<5;}
function redactCase(array $case,string $role):array {if($role==='AUDITOR'||($role==='SOC_ANALYST'&&$case['assignee']!=='SOC Analyst'))unset($case['notes']);return $case;}

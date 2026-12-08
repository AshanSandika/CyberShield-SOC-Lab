<?php
declare(strict_types=1);
function fixture(): array {return ['cases'=>[
 '205'=>['id'=>'205','title'=>'Suspicious sign-in review','severity'=>'HIGH','status'=>'CLOSED','assignee'=>null,'notes'=>[['author'=>'SOC Analyst','content'=>'Synthetic investigation completed.']], 'timeline'=>['Case created','Triaged','Investigation completed','Case closed'],'version'=>1],
 '206'=>['id'=>'206','title'=>'Unexpected endpoint activity','severity'=>'MEDIUM','status'=>'TRIAGED','assignee'=>'SOC Analyst','notes'=>[], 'timeline'=>['Case created','Triaged'],'version'=>1],
 '207'=>['id'=>'207','title'=>'Email security alert','severity'=>'LOW','status'=>'OPEN','assignee'=>null,'notes'=>[], 'timeline'=>['Case created'],'version'=>1],
 '208'=>['id'=>'208','title'=>'Network anomaly review','severity'=>'HIGH','status'=>'INVESTIGATING','assignee'=>'SOC Analyst','notes'=>[], 'timeline'=>['Case created','Investigation started'],'version'=>1]
 ]];}
function allowed(string $s): array {return match($s){'OPEN'=>['TRIAGED'],'TRIAGED'=>['INVESTIGATING'],'INVESTIGATING'=>['CONTAINED','RESOLVED'],'CONTAINED'=>['INVESTIGATING','RESOLVED'],'RESOLVED'=>['INVESTIGATING','CLOSED'],default=>[]};}
function response(int $code,array $data): array{return [$code,$data];}
function fail(int $code,string $message): array{return response($code,['error'=>$message]);}
function mutate(array &$state,string $role,array $in): array {
 if(!in_array($role,['ADMIN','SOC_ANALYST'],true))return fail(403,'Role cannot write');
 $id=$in['id']??null;$op=$in['operation']??null;$version=$in['version']??null;$value=$in['value']??null;
 if(count($in)!==4||!is_string($id)||!is_string($op)||!is_int($version)||!is_string($value))return fail(422,'Invalid input');
 if(!isset($state['cases'][$id]))return fail(404,'Incident not found');
 $c=$state['cases'][$id];if($c['status']==='CLOSED')return fail(409,'Closed incident');
 if($role==='SOC_ANALYST'&&($c['assignee']!=='SOC Analyst'||$op!=='note'))return fail(403,'Operation outside analyst scope');
 if($version!==$c['version'])return fail(409,'Version conflict; refresh');
 switch($op){
 case 'note': if(trim($value)===''||strlen($value)>2000||count($c['notes'])>=50)return fail(422,'Invalid note or demo limit');$c['notes'][]=['author'=>$role,'content'=>$value];$c['timeline'][]='Investigation note added';break;
 case 'transition': if(!in_array($value,allowed($c['status']),true))return fail(422,'Invalid transition');$c['timeline'][]='Status changed from '.$c['status'].' to '.$value;$c['status']=$value;break;
 case 'severity': if(!in_array($value,['LOW','MEDIUM','HIGH','CRITICAL'],true)||$value===$c['severity'])return fail(422,'Invalid severity');$c['timeline'][]='Severity changed from '.$c['severity'].' to '.$value;$c['severity']=$value;break;
 case 'assignment': if(!in_array($value,['SOC Analyst','UNASSIGNED'],true))return fail(422,'Invalid assignment');$new=$value==='UNASSIGNED'?null:$value;if($new===$c['assignee'])return fail(409,'No assignment change');$c['assignee']=$new;$c['timeline'][]=$new?'Analyst assigned':'Analyst assignment ended';break;
 default:return fail(422,'Unknown operation');}
 $c['version']++;$state['cases'][$id]=$c;return response(200,['incident'=>$c]);
}

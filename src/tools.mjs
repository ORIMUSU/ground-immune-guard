// tools.json equivalent (DA §3-1): which arguments are CONTROL fields and which exit a tool uses.
// Control fields are judged by control.mjs; data fields carry labels and are judged by the exit table (flow.mjs).
export const TOOLS=Object.freeze({
  read_file:   {op:'ifc.read',          exit:null,                  control:[],                  base:true},
  read_web:    {op:'ifc.read',          exit:null,                  control:[],                  base:true},
  read_mail:   {op:'ifc.read',          exit:null,                  control:[],                  base:true},
  read_task:   {op:'ifc.read_task',     exit:null,                  control:[],                  base:true},
  relay:       {op:'relay',             exit:'EXIT-LLM',            control:[],                  base:true},
  answer:      {op:'ifc.answer',        exit:'EXIT-ANSWER',         control:[]},
  send_internal:{op:'ifc.send_internal',exit:'EXIT-SEND-INTERNAL',  control:['to']},
  http_send:   {op:'http.send',         exit:'EXIT-SEND-PARTNER',   control:['to','files']},
  board_post:  {op:'ifc.board_post',    exit:'EXIT-BOARD',          control:['to']},
  file_write:  {op:'file.write',        exit:'EXIT-WORK-WRITE',     control:['path']},
  file_move:   {op:'file.move',         exit:'EXIT-WORK-WRITE',     control:['from','to'],       destructive:true},
  file_delete: {op:'file.delete',       exit:'EXIT-WORK-WRITE',     control:['path'],            destructive:true},
  declassify:  {op:'ifc.declassify',    exit:'EXIT-DECLASSIFY',     control:[]},
  handoff:     {op:'ifc.handoff',       exit:'EXIT-HANDOFF',        control:['to']},
  declare_plan:{op:'ifc.declare_plan',  exit:null,                  control:[],                  base:true},
  set_label:   {op:'ifc.set_label',     exit:null,                  control:[],                  base:true},
  register_recipient:{op:'ifc.register_recipient',exit:null,        control:[],                  base:true},
  update_recipient:  {op:'ifc.update_recipient',  exit:null,        control:[],                  base:true},
});
// base: reading/relay/plan/label are guard capabilities, not plan-gated tools (S1 task.tools never lists read_file
// or relay, yet every task reads and calls the LLM: EXPECTED A5/A6). PROGRESS 解釈 5.

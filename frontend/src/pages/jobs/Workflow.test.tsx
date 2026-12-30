import {phase,waiting,type Workflow} from "./Workflow";

const row:Workflow={id:"j",kind:"reconcile",workflow:"access_request",subject:"account",status:"pending",
  created_at:"2026-01-01",dry_run:false,finding_id:null,request_id:"r",mine:false,automatic_removal:false,whole_request:true,
  actions:[{id:"a",kind:"create_user",scope:"/a",required:true,approved:false,closed:false,attempts:0,status:"pending"}]};

it("keeps closed work, previews, automatic cleanup and failures out of review",()=>{
  for(const item of [{...row,dry_run:true},{...row,automatic_removal:true},{...row,status:"failed"},
    {...row,actions:[{...row.actions[0],closed:true}]},{...row,status:"retired"}]){
    expect(waiting(item)).toEqual([]);
  }
  expect(phase({...row,automatic_removal:true})).toBe("Removal pending");
  expect(phase({...row,status:"failed"})).toBe("Execution blocked");
});

it("distinguishes independent review, withdrawn approval and execution",()=>{
  expect(phase({...row,mine:true})).toBe("Awaiting another reviewer");
  expect(waiting({...row,actions:[{...row.actions[0],status:"withdrawn"}]})).toHaveLength(1);
  expect(phase({...row,status:"succeeded"})).toBe("Applied");
  expect(phase({...row,status:"succeeded",actions:[]})).toBe("No host change");
});

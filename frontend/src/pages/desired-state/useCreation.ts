import { useEffect, useRef } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";

// Keep resource names out of browser history. Switching roots clears this cache.
export function useCreation(list:string) {
  const cache=useQueryClient();
  const navigate=useNavigate();
  const location=useLocation();
  const current=useRef<string|null>(null);
  useEffect(()=>{
    current.current=location.key;
    return ()=>{current.current=null;};
  },[location.key]);
  const receipt=(key:string)=>["creation-receipt",list,key];
  function created(message:string):void {
    if(current.current!==location.key)return;
    cache.setQueryData(receipt(location.key),message);
    navigate(list,{replace:true,state:{receipt:location.key}});
  }
  const key=location.state?.receipt;
  return {created,cancel:()=>navigate(list),successMessage:typeof key==="string"?
    cache.getQueryData<string>(receipt(key)):undefined};
}

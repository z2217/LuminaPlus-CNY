// @vitest-environment jsdom
import { expect,it,vi } from "vitest";
import {routeNames,routeUrl} from "../routes";
import {displayMoney} from "../cost";
it("keeps last successful measurements and rejects future results",()=>{
 const a={at:36000000,name:"9929"}, b={at:36000000,name:"163"};
 expect(routeNames({x:{1:[a,a],2:[b,a],3:[{...a,at:1},{...b,at:36000002}]}},"x",36000001)).toEqual({1:["9929","9929"],2:["163","9929"],3:["9929",""]});
 expect(routeNames({x:{1:[null,b]}},"x",36000001)).toEqual({1:["","163"]});
 expect(routeNames({},"missing",36000000)).toEqual({});
});
it("converts prices without changing free plans",()=>{
 const rate={CNY:6.6,USD:1,HKD:7.8};
 const price=(currency:string,price:number)=>displayMoney({currency,price},rate).price;
 expect(price("$",3.99)).toBeCloseTo(26.334);
 expect(price("HK$",240)).toBeCloseTo(203.077);
 expect(price("¥",231)).toBe(231);
 expect(price("EUR",3)).toBeNaN();
 expect(price("$",-1)).toBe(-1);
});


it("loads public route data only on both monitor hosts by default",()=>{
 const url="https://raw.githubusercontent.com/z2217/LuminaPlus-CNY/routes/routes.json";
 try {
  for (const hostname of ["status.zhjt2217.com","cf-server-monitor.zhjt2217.workers.dev","status.zhjt2217.com.example.org"]) {
   vi.stubGlobal("location",{hostname,origin:"https://"+hostname});
   expect(routeUrl()).toBe(hostname.endsWith(".org") ? "" : url);
  }
 } finally {vi.unstubAllGlobals();}
});

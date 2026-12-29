import { expect,it } from "vitest";
import {routeTags} from "../routes";
import {displayMoney} from "../cost";
it("keeps ordinary tags and maps carrier ids",()=>{
 expect(routeTags("日本，移动:CMI/CMIN2,电信:163/9929;联通:4837/4837")).toEqual({tags:"日本",routes:{3:["CMI","CMIN2"],1:["163","9929"],2:["4837","4837"]}});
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

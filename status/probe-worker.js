import{runProbe as s}from"./probe.js";var r=e=>globalThis.postMessage(e);try{r({result:await s()})}catch(e){r({error:e instanceof Error?e.message:String(e)})}

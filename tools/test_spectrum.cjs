/* Persistent chart nodes retain transitions and zero channels stay empty. */
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const source=fs.readFileSync(__dirname+'/web_dashboard.html','utf8');
const start=source.indexOf('function renderSpectrumBars()');
const end=source.indexOf('// Entity Selection & Inspector',start);
let nodes=[],writes=0;
const container={
 querySelector:()=>nodes[0]||null,
 querySelectorAll:()=>nodes,
 set innerHTML(html){writes++;nodes=[...html.matchAll(/data-spectrum-channel="(\d+)"/g)].map(([,ch])=>({dataset:{spectrumChannel:ch},bar:{style:{}},locked:false,classList:{toggle(name,on){this.owner.locked=on;}},querySelector(){return this.bar;},setAttribute(key,value){this[key]=value;}}));nodes.forEach(n=>n.classList.owner=n);}
};
const context={document:{getElementById:()=>container},channelPackets:Array(14).fill(0),currentDefenseMode:'sentry',targetChannel:{value:'6'}};
vm.createContext(context);vm.runInContext(source.slice(start,end),context);
context.renderSpectrumBars();assert.equal(nodes.length,13);assert.ok(nodes.every(n=>n.bar.style.transform==='scaleY(0)'));
const oldNodes=nodes.slice();context.channelPackets[6]=20;context.channelPackets[1]=10;context.currentDefenseMode='lockdown';context.renderSpectrumBars();
assert.equal(writes,1);assert.ok(nodes.every((n,i)=>n===oldNodes[i]));
assert.equal(nodes[5].bar.style.transform,'scaleY(1)');assert.equal(nodes[0].bar.style.transform,'scaleY(0.5)');assert.equal(nodes[5].locked,true);assert.equal(nodes[0].locked,false);
assert.ok(nodes[5]['aria-label'].includes('20'));
context.channelPackets.fill(0);context.renderSpectrumBars();assert.ok(nodes.every(n=>n.bar.style.transform==='scaleY(0)'));
console.log('Spectrum: persistent nodes, relative activity, zero readings, keyboard labels and channel lock pass.');

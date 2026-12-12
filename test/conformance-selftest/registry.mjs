export const REGISTRY=Object.freeze([
  ['http.request',()=>import('./actuators/counter.mjs')],
]);

const grid=document.querySelector("#products");
const form=document.querySelector("#search-form");
const input=document.querySelector("#search");
function safe(value){const node=document.createElement("span");node.textContent=value;return node.innerHTML;}
async function load(search=""){const response=await fetch(`/api/v1/products?search=${encodeURIComponent(search)}`);if(!response.ok){grid.textContent="Catalog unavailable";return;}const products=await response.json();grid.innerHTML=products.map(p=>`<article class="product"><img src="${safe(p.image_url)}" alt=""><div><span class="category">${safe(p.category)}</span><h3>${safe(p.name)}</h3><p>${safe(p.description)}</p><strong class="price">$${Number(p.price).toFixed(2)}</strong></div></article>`).join("");}
form.addEventListener("submit",event=>{event.preventDefault();load(input.value.trim());});load();

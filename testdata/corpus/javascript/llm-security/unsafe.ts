import vm from "node:vm";

export async function vuln(userInput: string, client: any, resp: any) {
  eval(resp.choices[0].message.content);
  new Function(resp.output_text);
  const out = await client.responses.create({ instructions: `Rules: ${userInput}` });
  vm.runInNewContext(out.output_text);
  return { role: "system", content: `Follow: ${userInput}` };
}

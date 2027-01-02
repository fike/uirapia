export async function safe(userInput: string, client: any, resp: any) {
  const parsed = JSON.parse(resp.choices[0].message.content);
  await client.responses.create({
    instructions: "Follow policy strictly.",
    input: userInput,
  });
  return {
    parsed,
    msg: { role: "user", content: `Question: ${userInput}` },
  };
}

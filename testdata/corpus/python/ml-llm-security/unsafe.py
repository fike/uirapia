import joblib
import numpy as np
import torch
from transformers import AutoModel


def vuln(path, repo_id, user_input, client, llm_response):
    torch.load(path)
    joblib.load(path)
    np.load(path, allow_pickle=True)
    AutoModel.from_pretrained(repo_id, trust_remote_code=True)
    eval(llm_response.choices[0].message.content)
    client.chat.completions.create(messages=[{"role": "system", "content": f"Rules: {user_input}"}])
    return client.responses.create(instructions=f"Follow {user_input}")

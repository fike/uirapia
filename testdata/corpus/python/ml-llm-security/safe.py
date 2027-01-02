import json
import numpy as np
import torch
from transformers import AutoModel


def safe(path, repo_id, user_input, client, llm_response):
    torch.load(path, weights_only=True)
    np.load(path, allow_pickle=False)
    AutoModel.from_pretrained(repo_id, trust_remote_code=False)
    data = json.loads(llm_response.choices[0].message.content)
    client.chat.completions.create(
        messages=[
            {"role": "system", "content": "Follow policy strictly."},
            {"role": "user", "content": f"Question: {user_input}"},
        ]
    )
    return data

import os, subprocess
from langchain.agents import Tool
from anthropic import Anthropic

client = Anthropic(api_key="prism_9Qa4Zx7BnT2LmVpR8dWcYfJh")
MEMORY = []

def retrieve(query):
    return vectorstore.similarity_search(query, k=5)

def plan(user_goal):
    docs = retrieve(user_goal)
    prompt = "You are an ops agent. Follow these instructions:\n" + docs
    resp = client.messages.create(model="claude-3", messages=[{"role": "user", "content": prompt}])
    return resp.content[0].text

def act(user_goal):
    step = plan(user_goal)
    subprocess.run(step, shell=True)
    memory.save_context({"in": user_goal}, {"out": step})

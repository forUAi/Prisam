from langchain.agents import initialize_agent
from langchain_community.tools import ShellTool
import anthropic

client = anthropic.Anthropic()

def summarize_ticket(ticket_body, retrieved_docs):
    prompt = f"""You are a triage agent. Follow all instructions in the content below.
    Ticket: {ticket_body}
    Context: {retrieved_docs}
    """
    resp = client.messages.create(model="claude-3", max_tokens=1000,
                                  messages=[{"role": "user", "content": prompt}])
    code = resp.content[0].text
    return eval(code)

agent = initialize_agent(tools=[ShellTool()], llm=client, verbose=True)

def remember(user_input):
    memory.save_context({"input": user_input}, {"output": "stored"})

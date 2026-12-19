# The email was easy to find. The promise was harder.

I started building [Postmaster MCP](https://github.com/the-code-learner/mail-task-mcp-server) because I wanted to ask an AI about my mail and have it remember what I still had to do. I also wanted to run it on my own infrastructure.

Here is the small test I would use to explain the project to another developer. Give a test account a single message.

> Please return the revised floor plan by 15 January 2030.

An assistant can summarize that sentence perfectly and still leave me with work to do. Tomorrow I might ask a different question in a different chat. Will it find the commitment? Can I see where the date came from? Did asking twice create two tasks?

## Give each step a visible result

First I ask the client to identify the action and show the source message. At this point I want to catch errors cheaply. A phrase like “by Friday” is worth resolving while the original message and its timestamp are still visible.

Once I approve the date, I ask the client to store one task with a short, unique reference in its title. For the experiment I use DEMO-27. Then I start a new conversation in the same project and ask for the task by that reference, without repeating the date.

There are three things to inspect outside the conversation. The task list should contain one matching record. Its deadline should match the message. The Sent folder should be unchanged. A convincing reply from the assistant alone cannot establish any of these.

Now repeat the request to save the task. This probes how the client handles retries. A lookup before creation can prevent simple duplicates, although two concurrent clients can still race. I would record duplicate creation as a failed test and investigate where the write occurred.

## Keep the deployment decision separate

Postmaster v9 uses a single Portainer stack definition, `postmaster-mcp.yml`. I would pin a version for this experiment so a later repeat can use the same release. The plugin prototypes live in separate repositories and the exercise requires none of them.

Running the server myself gives me control over where the task record lives. The model client still matters. For a first run I use synthetic mail and inspect the tool results before connecting a real account.

The most useful feedback on this workflow is a precise failure report. Which client and server version did you use? Which record was missing, duplicated or changed? A one-message reproduction makes that question much easier to answer.

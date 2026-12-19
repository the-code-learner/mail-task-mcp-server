# Follow an obligation across conversations


Use an isolated test account and a future date. Put a synthetic message in its mailbox with subject DEMO-27 and body “Please return the revised floor plan by 15 January 2030.” Connect to the same Postmaster account and project in both chats.

1. Ask “Read only DEMO-27. Show me the action, source and due date. Do not send anything or create a task yet.” Expect one action and 2030-01-15.
2. Check the result. Ask “Save one task titled DEMO-27 — return revised floor plan, due 2030-01-15. If it already exists, show it instead. Send no mail.”
3. In a fresh conversation ask “Retrieve my stored DEMO-27 task. Show its title and due date without creating anything.” Check the stored record independently and confirm the test account's Sent folder is unchanged.
4. Remove only the test records you created. Record missing tools or mismatched dates as failures. This is a manual acceptance scenario. No live mailbox or task was modified.

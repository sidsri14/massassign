const allowed = pick(req.body, ["name", "email"]);
await User.create(allowed);

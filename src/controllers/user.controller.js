import { toUserView } from '../views/user.view.js';

export async function getMe(req, res) {
  res.status(200).json({ success: true, data: toUserView(req.user) });
}

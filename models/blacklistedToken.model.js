import mongoose from 'mongoose';
import { JWT_EXPIRES_IN } from '../config/env.js';

const blacklistedTokenSchema = new mongoose.Schema({
	token: {
		type: String,
		required: true,
		unique: true,
	},
	createdAt: {
		type: Date,
		default: Date.now,
		expires: JWT_EXPIRES_IN, // token otomatis dihapus setelah 1 hari
	},
});

const BlacklistedToken = mongoose.model('BlacklistedToken', blacklistedTokenSchema);

export default BlacklistedToken;

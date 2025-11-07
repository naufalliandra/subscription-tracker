import bcrypt from 'bcryptjs';
import User from '../models/user.model.js';

export const getUsers = async (req, res, next) => {
	try {
		const users = await User.find();
		res.status(200).json({
			success: true,
			message: 'Users fetched successfully',
			data: users,
		});
	} catch (error) {
		next(error);
	}
};

export const getUser = async (req, res, next) => {
	try {
		const user = await User.findById(req.params.id).select('-password');
		if (!user) {
			const error = new Error('User not found');
			error.statusCode = 404;
			throw error;
		}

		res.status(200).json({
			success: true,
			message: 'User fetched successfully',
			data: user,
		});
	} catch (error) {
		next(error);
	}
};

export const updateUser = async (req, res, next) => {
	try {
		const { id } = req.params;
		const updates = req.body;

		if (updates.password) delete updates.password; // Prevent password updates here

		if (req.user.id !== id) {
			const error = new Error('Unauthorized to update this user');
			error.statusCode = 403;
			throw error;
		}

		const allowedFields = ['username', 'email'];
		const invalidFields = Object.keys(updates).filter((key) => !allowedFields.includes(key));

		if (invalidFields.length > 0) {
			const error = new Error(`Invalid fields: ${invalidFields.join(', ')}`);
			error.statusCode = 400;
			throw error;
		}

		if (updates.email && !/^\S+@\S+\.\S+$/.test(updates.email)) {
			const error = new Error('Please use a valid email address');
			error.statusCode = 400;
			throw error;
		}

		if (updates.email) {
			const existingUser = await User.findOne({ email: updates.email });
			if (existingUser && existingUser._id.toString() !== id) {
				const error = new Error('Email is already in use');
				error.statusCode = 400;
				throw error;
			}
		}

		const updatedUser = await User.findByIdAndUpdate(id, updates, {
			new: true,
			runValidators: true,
		}).select('-password');

		if (!updatedUser) {
			const error = new Error('User not found');
			error.statusCode = 404;
			throw error;
		}

		res.status(200).json({
			success: true,
			message: 'User updated successfully',
			data: updateUser,
		});
	} catch (error) {
		next(error);
	}
};

export const deleteUser = async (req, res, next) => {
	try {
		const { id } = req.params;

		if (req.user.id !== id) {
			const error = new Error('Unauthorized to delete this user');
			error.statusCode = 403;
			throw error;
		}

		const deletedUser = await User.findByIdAndDelete(id).select('-password');

		if (!deletedUser) {
			const error = new Error('User not found');
			error.statusCode = 404;
			throw error;
		}

		res.status(200).json({
			success: true,
			message: 'User deleted successfully',
			data: deletedUser,
		});
	} catch (error) {
		next(error);
	}
};

export const updatePassword = async (req, res, next) => {
	try {
		const { id } = req.params;
		const { currentPassword, newPassword, confirmPassword } = req.body;

		if (req.user.id !== id) {
			const error = new Error('Unauthorized to update this user’s password');
			error.statusCode = 403;
			throw error;
		}

		if (!currentPassword || !newPassword || !confirmPassword) {
			const error = new Error('All password fields are required');
			error.statusCode = 400;
			throw error;
		}

		if (newPassword !== confirmPassword) {
			const error = new Error('New password and confirmation do not match');
			error.statusCode = 400;
			throw error;
		}

		if (newPassword.length < 6) {
			const error = new Error('Password must be at least 6 characters');
			error.statusCode = 400;
			throw error;
		}

		const user = await User.findById(id);
		if (!user) {
			const error = new Error('User not found');
			error.statusCode = 404;
			throw error;
		}

		const isPasswordValid = await bcrypt.compare(currentPassword, user.password);
		if (!isPasswordValid) {
			const error = new Error('Current password is incorrect');
			error.statusCode = 401;
			throw error;
		}

		const salt = await bcrypt.genSalt(10);
		const hashedPassword = await bcrypt.hash(newPassword, salt);

		user.password = hashedPassword;
		await user.save();

		res.status(200).json({
			success: true,
			message: 'Password updated successfully',
		});
	} catch (error) {
		next(error);
	}
};

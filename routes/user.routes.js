import { Router } from 'express';
import authorize from '../middlewares/auth.middleware.js';
import { deleteUser, getUser, getUsers, updateUser, updatePassword } from '../controllers/user.controller.js';

const userRouter = Router();

userRouter.get('/', getUsers);

userRouter.get('/:id', authorize, getUser);

userRouter.put('/:id', authorize, updateUser);

userRouter.delete('/:id', authorize, deleteUser);

userRouter.put('/:id/update-password', authorize, updatePassword);

export default userRouter;

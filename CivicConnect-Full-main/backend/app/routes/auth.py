# app/routes/auth.py - Updated with better error handling
from fastapi import APIRouter, HTTPException, status, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from app.supabase_client import (
    sign_up_user, sign_in_user, get_user_from_token, 
    insert_data, get_data, sign_out_user, update_data
)
from app.schemas import (
    UserLogin, UserRegister, AuthResponse, ProfileResponse, 
    TokenResponse, BaseResponse
)
from typing import Optional
import logging

# Configure logging
logger = logging.getLogger(__name__)

# Create router
router = APIRouter()
security = HTTPBearer(auto_error=False)


async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)) -> dict:
    """Get current user from JWT token."""
    if not credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    try:
        token = credentials.credentials
        user_response = get_user_from_token(token)
        
        if not user_response or not user_response.user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authentication credentials",
                headers={"WWW-Authenticate": "Bearer"},
            )
        
        # Get profile data
        profile_data = get_data("profiles", {"id": user_response.user.id})
        if not profile_data:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User profile not found"
            )
        
        return {
            "user": user_response.user,
            "profile": profile_data[0],
            "token": token
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Authentication error: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )


async def get_current_user_optional(credentials: HTTPAuthorizationCredentials = Depends(security)) -> Optional[dict]:
    """Get current user from JWT token, but don't raise error if not authenticated."""
    if not credentials:
        return None
    
    try:
        return await get_current_user(credentials)
    except HTTPException:
        return None


def require_roles(allowed_roles: list):
    """Decorator to require specific roles."""
    def role_checker(current_user: dict = Depends(get_current_user)):
        user_role = current_user["profile"]["role"]
        if user_role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. Required roles: {allowed_roles}"
            )
        return current_user
    return role_checker


@router.post("/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
async def register(user_data: UserRegister):
    """Register a new user."""
    try:
        # Sign up user in Supabase Auth
        auth_response = sign_up_user(
            email=user_data.email,
            password=user_data.password,
            metadata={
                "full_name": user_data.full_name,
                "phone": user_data.phone
            }
        )
        
        if not auth_response.user:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="User registration failed"
            )
        
        user_id = auth_response.user.id
        access_token = auth_response.session.access_token if auth_response.session else None
        
        if not access_token:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Failed to generate access token"
            )
        
        # Clean phone number if provided
        phone_number = None
        if user_data.phone:
            # Remove all non-digit characters and validate
            import re
            digits_only = re.sub(r'\D', '', user_data.phone)
            if len(digits_only) >= 10:
                phone_number = user_data.phone  # Keep original formatting
        
        # Create profile in profiles table
        profile_data = {
            "id": user_id,
            "full_name": user_data.full_name,
            "phone": phone_number,  # Use cleaned phone number
            "role": "citizen"
        }
        
        try:
            insert_data("profiles", profile_data)
        except Exception as profile_error:
            logger.error(f"Profile creation failed: {str(profile_error)}")
            # If profile creation fails, we should still return the auth info
            # since the user was created in Supabase Auth
        
        # Get the created profile
        try:
            profile = get_data("profiles", {"id": user_id})
            if profile:
                profile_response = ProfileResponse(**profile[0])
            else:
                # Fallback profile response if database query fails
                profile_response = ProfileResponse(
                    id=user_id,
                    full_name=user_data.full_name,
                    phone=phone_number,
                    role="citizen",
                    department=None,
                    created_at=auth_response.user.created_at
                )
        except Exception as e:
            logger.error(f"Profile fetch failed: {str(e)}")
            # Fallback profile response
            profile_response = ProfileResponse(
                id=user_id,
                full_name=user_data.full_name,
                phone=phone_number,
                role="citizen",
                department=None,
                created_at=auth_response.user.created_at
            )
        
        logger.info(f"User registered successfully: {user_data.email}")
        
        return AuthResponse(
            success=True,
            message="User registered successfully",
            access_token=access_token,
            user=profile_response
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Registration error for {user_data.email}: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Registration failed. Please try again."
        )


@router.post("/login", response_model=AuthResponse)
async def login(credentials: UserLogin):
    """Login user."""
    try:
        # Sign in user
        auth_response = sign_in_user(
            email=credentials.email,
            password=credentials.password
        )
        
        if not auth_response.user or not auth_response.session:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password"
            )
        
        user_id = auth_response.user.id
        access_token = auth_response.session.access_token
        
        # Get profile data with error handling
        try:
            profile_data = get_data("profiles", {"id": user_id})
            if not profile_data:
                # Create profile if it doesn't exist
                profile_data = {
                    "id": user_id,
                    "full_name": auth_response.user.user_metadata.get("full_name"),
                    "phone": auth_response.user.user_metadata.get("phone"),
                    "role": "citizen"
                }
                insert_data("profiles", profile_data)
                profile_data = [profile_data]
            
            # Clean phone number if it exists and is invalid
            profile = profile_data[0]
            if profile.get("phone"):
                import re
                digits_only = re.sub(r'\D', '', profile["phone"])
                if len(digits_only) < 10:
                    profile["phone"] = None  # Clear invalid phone number
            
            profile_response = ProfileResponse(**profile)
            
        except Exception as profile_error:
            logger.error(f"Profile handling error: {str(profile_error)}")
            # Create a minimal profile response
            profile_response = ProfileResponse(
                id=user_id,
                full_name=auth_response.user.user_metadata.get("full_name", "User"),
                phone=None,  # Set to None to avoid validation errors
                role="citizen",
                department=None,
                created_at=auth_response.user.created_at
            )
        
        logger.info(f"User logged in successfully: {credentials.email}")
        
        return AuthResponse(
            success=True,
            message="Login successful",
            access_token=access_token,
            user=profile_response
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Login error for {credentials.email}: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password"
        )


@router.post("/logout", response_model=BaseResponse)
async def logout(current_user: dict = Depends(get_current_user)):
    """Logout user."""
    try:
        # Sign out from Supabase (this invalidates the session)
        sign_out_user(current_user["token"])
        
        logger.info(f"User logged out successfully: {current_user['user'].email}")
        
        return BaseResponse(
            success=True,
            message="Logged out successfully"
        )
        
    except Exception as e:
        logger.error(f"Logout error: {str(e)}")
        # Even if logout fails on server side, return success
        # as the client should discard the token anyway
        return BaseResponse(
            success=True,
            message="Logged out successfully"
        )


@router.get("/me", response_model=ProfileResponse)
async def get_current_user_profile(current_user: dict = Depends(get_current_user)):
    """Get current user profile."""
    try:
        profile = current_user["profile"]
        
        # Clean phone number if it's invalid
        if profile.get("phone"):
            import re
            digits_only = re.sub(r'\D', '', profile["phone"])
            if len(digits_only) < 10:
                profile["phone"] = None
        
        return ProfileResponse(**profile)
    except Exception as e:
        logger.error(f"Get profile error: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to fetch user profile"
        )


@router.post("/verify-token", response_model=TokenResponse)
async def verify_token(current_user: Optional[dict] = Depends(get_current_user_optional)):
    """Verify if the provided token is valid."""
    if current_user:
        try:
            profile = current_user["profile"]
            
            # Clean phone number if it's invalid
            if profile.get("phone"):
                import re
                digits_only = re.sub(r'\D', '', profile["phone"])
                if len(digits_only) < 10:
                    profile["phone"] = None
            
            return TokenResponse(
                valid=True,
                user=ProfileResponse(**profile)
            )
        except Exception as e:
            logger.error(f"Token verification error: {str(e)}")
            return TokenResponse(valid=False)
    else:
        return TokenResponse(valid=False)


@router.post("/refresh", response_model=AuthResponse)
async def refresh_access_token(current_user: dict = Depends(get_current_user)):
    """Refresh access token."""
    try:
        # In Supabase, we typically just return the current token
        # as tokens are long-lived. In production, you might want to
        # implement proper token refresh logic
        
        profile = current_user["profile"]
        
        # Clean phone number if it's invalid
        if profile.get("phone"):
            import re
            digits_only = re.sub(r'\D', '', profile["phone"])
            if len(digits_only) < 10:
                profile["phone"] = None
        
        return AuthResponse(
            success=True,
            message="Token is still valid",
            access_token=current_user["token"],
            user=ProfileResponse(**profile)
        )
        
    except Exception as e:
        logger.error(f"Token refresh error: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token refresh failed"
        )


@router.get("/roles")
async def get_available_roles():
    """Get list of available user roles."""
    return {
        "roles": [
            {"value": "citizen", "label": "Citizen"},
            {"value": "staff", "label": "Staff"},
            {"value": "supervisor", "label": "Supervisor"},
            {"value": "admin", "label": "Administrator"}
        ]
    }


@router.get("/permissions")
async def get_user_permissions(current_user: dict = Depends(get_current_user)):
    """Get current user's permissions based on role."""
    user_role = current_user["profile"]["role"]
    
    permissions = {
        "citizen": [
            "create_issue",
            "view_own_issues",
            "vote_on_issues",
            "view_public_issues"
        ],
        "staff": [
            "view_assigned_issues",
            "update_issue_status",
            "create_issue_updates",
            "view_department_issues"
        ],
        "supervisor": [
            "assign_issues",
            "view_department_stats",
            "manage_staff_assignments",
            "approve_issue_resolutions"
        ],
        "admin": [
            "manage_users",
            "view_all_issues",
            "system_configuration",
            "access_analytics"
        ]
    }
    
    return {
        "role": user_role,
        "permissions": permissions.get(user_role, [])
    }
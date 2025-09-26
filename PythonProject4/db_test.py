from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from passlib.context import CryptContext
from jose import JWTError, jwt
from typing import List, Dict
import uuid
import datetime

# -------------------
# Config
# -------------------
SECRET_KEY = "12345"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

app = FastAPI(title="Google Meet Clone API", version="1.5.1")

# -------------------
# Password Hashing
# -------------------
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def hash_password(password: str):
    return pwd_context.hash(password)

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

# -------------------
# JWT Helpers
# -------------------
def create_access_token(data: dict, expires_delta: int = None):
    to_encode = data.copy()
    expire = datetime.datetime.utcnow() + datetime.timedelta(
        minutes=expires_delta or ACCESS_TOKEN_EXPIRE_MINUTES
    )
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

# -------------------
# Models
# -------------------
class User(BaseModel):
    username: str
    password: str

class Token(BaseModel):
    access_token: str
    token_type: str

class Meeting(BaseModel):
    meeting_link: str

class JoinMeetingRequest(BaseModel):
    meeting_link: str

class MultiJoinMeetingRequest(BaseModel):
    meeting_link: str
    users: List[str]

class RemoveParticipantRequest(BaseModel):
    meeting_link: str
    username: str

# -------------------
# Dummy Database
# -------------------
fake_users_db: Dict[str, dict] = {}
meetings_db: Dict[str, dict] = {}

# -------------------
# User APIs
# -------------------
@app.post("/signup", summary="User Signup")
def signup(user: User):
    if user.username in fake_users_db:
        raise HTTPException(status_code=400, detail="User already exists")
    hashed_pw = hash_password(user.password)
    fake_users_db[user.username] = {"username": user.username, "hashed_password": hashed_pw}
    return {"msg": "User created successfully"}

@app.post("/login", response_model=Token, summary="Login and Get Token")
def login(user: User):
    user_dict = fake_users_db.get(user.username)
    if not user_dict or not verify_password(user.password, user_dict["hashed_password"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token({"sub": user.username})
    return {"access_token": token, "token_type": "bearer"}

# -------------------
# Bearer Token Only
# -------------------
security = HTTPBearer()

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None or username not in fake_users_db:
            raise HTTPException(status_code=401, detail="Invalid authentication")
        return username
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# -------------------
# Meeting APIs
# -------------------
@app.post("/create_meeting", response_model=Meeting, summary="Create Meeting")
def create_meeting(current_user: str = Depends(get_current_user)):
    meeting_id = str(uuid.uuid4())[:8]
    meeting_link = f"https://mymeetapp.com/meet/{meeting_id}"
    meetings_db[meeting_link] = {
        "host": current_user,
        "participants": [current_user],
    }
    return {"meeting_link": meeting_link}

@app.post("/join_meeting", summary="Join an Existing Meeting (Single User)")
def join_meeting(request: JoinMeetingRequest, current_user: str = Depends(get_current_user)):
    meeting = meetings_db.get(request.meeting_link)
    if not meeting:
        raise HTTPException(status_code=404, detail="Meeting not found")

    if current_user not in meeting["participants"]:
        meeting["participants"].append(current_user)

    return {"msg": f"{current_user} joined meeting {request.meeting_link}"}

@app.post("/multi_join_meeting", summary="Add Multiple Users (Registered or Guests)")
def multi_join_meeting(request: MultiJoinMeetingRequest, current_user: str = Depends(get_current_user)):
    meeting = meetings_db.get(request.meeting_link)
    if not meeting:
        raise HTTPException(status_code=404, detail="Meeting not found")

    if meeting["host"] != current_user:
        raise HTTPException(status_code=403, detail="Only host can add multiple participants")

    added_users = []
    for user in request.users:
        if user not in meeting["participants"]:
            meeting["participants"].append(user)
            added_users.append(user)

    return {
        "msg": f"{len(added_users)} user(s) added",
        "added_users": added_users,
        "all_participants": meeting["participants"]
    }

@app.get("/participants", summary="View Participants in a Meeting")
def view_participants(meeting_link: str, current_user: str = Depends(get_current_user)):
    meeting = meetings_db.get(meeting_link)
    if not meeting:
        raise HTTPException(status_code=404, detail="Meeting not found")

    participant_details = []
    for username in meeting["participants"]:
        user_data = fake_users_db.get(username)
        participant_details.append({
            "username": username,
        })

    return {
        "meeting_link": meeting_link,
        "host": meeting["host"],
        "participants": participant_details
    }

@app.post("/remove_participant", summary="Remove a Participant (Host Only)")
def remove_participant(request: RemoveParticipantRequest, current_user: str = Depends(get_current_user)):
    meeting = meetings_db.get(request.meeting_link)
    if not meeting:
        raise HTTPException(status_code=404, detail="Meeting not found")

    if meeting["host"] != current_user:
        raise HTTPException(status_code=403, detail="Only host can remove participants")

    if request.username == meeting["host"]:
        raise HTTPException(status_code=400, detail="Host cannot be removed")

    if request.username not in meeting["participants"]:
        raise HTTPException(status_code=404, detail="User not in meeting")

    meeting["participants"].remove(request.username)

    return {
        "msg": f"User {request.username} removed",
        "remaining_participants": meeting["participants"]
    }
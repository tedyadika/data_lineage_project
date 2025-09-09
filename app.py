from fastapi import FastAPI, HTTPException, BackgroundTasks, Depends, Security, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional
import os
import git
import tempfile
import shutil
import json
import re
import asyncio
import aiofiles
from pathlib import Path
import logging
from datetime import datetime, timedelta
import redis
from sqlalchemy import create_engine, Column, Integer, String, DateTime, Text, JSON, Boolean
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from sqlalchemy.dialects.postgresql import UUID
import uuid
import jwt
from passlib.context import CryptContext
import structlog
import time

# Configuration
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://lineage:password@localhost:5432/lineage_db")
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379")
SECRET_KEY = os.getenv("SECRET_KEY", "your-secret-key-change-in-production")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# Database setup
engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# Redis setup
try:
    redis_client = redis.from_url(REDIS_URL, decode_responses=True)
except:
    redis_client = None
    print("Redis not available - using memory storage")

# Security
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBearer()

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Database Models
class User(Base):
    __tablename__ = "users"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email = Column(String, unique=True, index=True, nullable=False)
    username = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

class AnalysisJob(Base):
    __tablename__ = "analysis_jobs"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), nullable=False)
    source_type = Column(String, nullable=False)
    config = Column(JSON, nullable=False)
    status = Column(String, default="pending")
    progress = Column(Integer, default=0)
    message = Column(String, default="")
    results = Column(JSON)
    error = Column(Text)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    completed_at = Column(DateTime)

def create_tables():
    """Create database tables"""
    Base.metadata.create_all(bind=engine)
    print("Database tables created successfully")

# Pydantic Models
class UserCreate(BaseModel):
    email: str
    username: str
    password: str

class UserResponse(BaseModel):
    id: str
    email: str
    username: str
    is_active: bool
    created_at: datetime

class Token(BaseModel):
    access_token: str
    token_type: str

class GitHubConfig(BaseModel):
    repo_url: str
    branch: Optional[str] = "main"
    token: Optional[str] = None
    directories: Optional[List[str]] = None

class DirectoryConfig(BaseModel):
    path: str
    recursive: Optional[bool] = True
    file_extensions: Optional[List[str]] = [".ipynb", ".py", ".sql"]

class AnalysisRequest(BaseModel):
    source_type: str = Field(..., regex="^(github|directory)$")
    config: Dict[str, Any]

class AnalysisResponse(BaseModel):
    id: str
    status: str
    message: str
    created_at: datetime

# In-memory fallback for when Redis is not available
memory_cache = {}
memory_status = {}

# Dependency functions
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Security(security),
    db: Session = Depends(get_db)
):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: str = payload.get("sub")
        if user_id is None:
            raise HTTPException(status_code=401, detail="Invalid token")
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")
    
    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return user

# Enhanced Data Lineage Analyzer
class ProductionDataLineageAnalyzer:
    def __init__(self):
        self.supported_extensions = {'.ipynb', '.py', '.sql'}
        
    async def analyze_github_repo(self, config: GitHubConfig, analysis_id: str) -> Dict[str, Any]:
        """Enhanced GitHub analysis with progress tracking"""
        temp_dir = None
        try:
            await self._update_progress(analysis_id, 10, "Cloning repository...")
            
            temp_dir = tempfile.mkdtemp()
            
            logger.info(f"Cloning repository: {config.repo_url}")
            if config.token:
                auth_url = config.repo_url.replace('https://', f'https://{config.token}@')
                repo = git.Repo.clone_from(auth_url, temp_dir, branch=config.branch)
            else:
                repo = git.Repo.clone_from(config.repo_url, temp_dir, branch=config.branch)
            
            await self._update_progress(analysis_id, 30, "Analyzing repository structure...")
            
            # Get repo metadata
            repo_info = {
                'repo_url': config.repo_url,
                'branch': config.branch,
                'commit_hash': repo.head.commit.hexsha,
                'commit_date': repo.head.commit.committed_datetime.isoformat(),
                'analyzed_at': datetime.utcnow().isoformat()
            }
            
            # Analyze files
            analysis_paths = [os.path.join(temp_dir, d) for d in config.directories] if config.directories else [temp_dir]
            
            dependencies = []
            metadata = {**repo_info, 'total_files': 0, 'file_types': {}}
            
            for i, path in enumerate(analysis_paths):
                if os.path.exists(path):
                    progress = 30 + (i / len(analysis_paths)) * 50
                    await self._update_progress(analysis_id, int(progress), f"Analyzing {os.path.basename(path)}...")
                    
                    path_deps, path_meta = await self.analyze_directory(path, recursive=True)
                    dependencies.extend(path_deps)
                    metadata['total_files'] += path_meta['total_files']
                    
                    for ext, count in path_meta['file_types'].items():
                        metadata['file_types'][ext] = metadata['file_types'].get(ext, 0) + count
            
            await self._update_progress(analysis_id, 90, "Creating lineage graph...")
            
            result = self.create_lineage_graph(dependencies, metadata)
            return result
            
        except Exception as e:
            logger.error(f"GitHub analysis failed for {analysis_id}: {str(e)}")
            raise HTTPException(status_code=500, detail=f"GitHub analysis failed: {str(e)}")
        finally:
            if temp_dir and os.path.exists(temp_dir):
                shutil.rmtree(temp_dir)
    
    async def analyze_directory(self, directory_path: str, recursive: bool = True) -> tuple:
        """Analyze local directory"""
        if not os.path.exists(directory_path):
            raise HTTPException(status_code=404, detail=f"Directory not found: {directory_path}")
        
        dependencies = []
        metadata = {'total_files': 0, 'file_types': {}}
        
        try:
            if recursive:
                for root, dirs, files in os.walk(directory_path):
                    for file in files:
                        file_path = os.path.join(root, file)
                        if self.is_supported_file(file_path):
                            try:
                                file_deps = await self.analyze_file(file_path)
                                dependencies.extend(file_deps)
                                
                                ext = Path(file_path).suffix
                                metadata['file_types'][ext] = metadata['file_types'].get(ext, 0) + 1
                                metadata['total_files'] += 1
                            except Exception as e:
                                logger.warning(f"File analysis failed for {file_path}: {str(e)}")
            else:
                for file in os.listdir(directory_path):
                    file_path = os.path.join(directory_path, file)
                    if os.path.isfile(file_path) and self.is_supported_file(file_path):
                        try:
                            file_deps = await self.analyze_file(file_path)
                            dependencies.extend(file_deps)
                            
                            ext = Path(file_path).suffix
                            metadata['file_types'][ext] = metadata['file_types'].get(ext, 0) + 1
                            metadata['total_files'] += 1
                        except Exception as e:
                            logger.warning(f"File analysis failed for {file_path}: {str(e)}")
            
            return dependencies, metadata
            
        except Exception as e:
            logger.error(f"Directory analysis failed for {directory_path}: {str(e)}")
            raise HTTPException(status_code=500, detail=f"Directory analysis failed: {str(e)}")
    
    def is_supported_file(self, file_path: str) -> bool:
        """Check if file extension is supported"""
        return Path(file_path).suffix.lower() in self.supported_extensions
    
    async def analyze_file(self, file_path: str) -> List[Dict[str, Any]]:
        """Analyze individual file for dependencies"""
        try:
            async with aiofiles.open(file_path, 'r', encoding='utf-8') as f:
                content = await f.read()
            
            file_name = os.path.basename(file_path)
            dependencies = []
            
            if file_path.endswith('.ipynb'):
                dependencies = self.parse_jupyter_notebook(content, file_name)
            elif file_path.endswith('.py'):
                dependencies = self.parse_python_file(content, file_name)
            elif file_path.endswith('.sql'):
                dependencies = self.parse_sql_file(content, file_name)
            
            return dependencies
            
        except Exception as e:
            logger.warning(f"Could not analyze file {file_path}: {str(e)}")
            return []
    
    def parse_jupyter_notebook(self, content: str, file_name: str) -> List[Dict[str, Any]]:
        """Parse Jupyter notebook for data dependencies"""
        try:
            notebook = json.loads(content)
            sql_code = ''
            python_code = ''
            
            for cell in notebook.get('cells', []):
                if cell.get('cell_type') == 'code' and cell.get('source'):
                    source = ''.join(cell['source']) if isinstance(cell['source'], list) else cell['source']
                    
                    if '%%sql' in source or '%sql' in source or \
                       re.search(r'^\s*(SELECT|INSERT|UPDATE|DELETE|CREATE|WITH)', source, re.IGNORECASE | re.MULTILINE):
                        sql_code += re.sub(r'^%+sql\s*', '', source, flags=re.MULTILINE) + '\n\n'
                    elif source.strip():
                        python_code += source + '\n\n'
            
            dependencies = []
            
            if python_code.strip():
                if 'tables_mapping' in python_code:
                    dependencies.extend(self.parse_data_product_pattern(python_code, file_name))
                else:
                    dependencies.extend(self.parse_standard_python(python_code, file_name))
            
            if sql_code.strip():
                dependencies.extend(self.parse_sql_content(sql_code, file_name))
            
            return dependencies
            
        except json.JSONDecodeError as e:
            logger.warning(f"Invalid JSON in notebook {file_name}: {str(e)}")
            return []
    
    def parse_python_file(self, content: str, file_name: str) -> List[Dict[str, Any]]:
        """Parse Python file for data dependencies"""
        if 'tables_mapping' in content:
            return self.parse_data_product_pattern(content, file_name)
        else:
            return self.parse_standard_python(content, file_name)
    
    def parse_sql_file(self, content: str, file_name: str) -> List[Dict[str, Any]]:
        """Parse SQL file for data dependencies"""
        return self.parse_sql_content(content, file_name)
    
    def parse_data_product_pattern(self, python_code: str, file_name: str) -> List[Dict[str, Any]]:
        """Enhanced parser for data product patterns"""
        dependencies = []
        
        # Extract source tables from tables_mapping
        mapping_match = re.search(r'tables_mapping\s*=\s*{([\s\S]*?)}', python_code)
        if mapping_match:
            mapping_lines = mapping_match.group(1).split('\n')
            for line in mapping_lines:
                match = re.search(r'[\'"`](\w+)[\'"`]:\s*\[', line)
                if match:
                    table_name = match.group(1)
                    dependencies.append({
                        'source': table_name,
                        'target': f'df_{table_name}',
                        'type': 'load',
                        'file': file_name
                    })
        
        # Find dataframe assignments
        lines = python_code.split('\n')
        for line in lines:
            match = re.search(r'df_(\w+)\s*=\s*(?:dict_source_tables|source_tables)\[[\'"`](\w+)[\'"`]\]', line)
            if match:
                dependencies.append({
                    'source': match.group(2),
                    'target': f'df_{match.group(1)}',
                    'type': 'load',
                    'file': file_name
                })
        
        # Find join operations
        join_match = re.search(r'df_(\w+)\s*=\s*df_(\w+)([\s\S]*?)\.select\(', python_code)
        if join_match:
            target_table = f'df_{join_match.group(1)}'
            join_content = join_match.group(0)
            
            df_matches = re.findall(r'df_(\w+)', join_content)
            joined_tables = list(set([f'df_{match}' for match in df_matches]))
            
            for table in joined_tables:
                dependencies.append({
                    'source': table,
                    'target': target_table,
                    'type': 'join',
                    'file': file_name
                })
        
        # Find save operations
        save_match = re.search(r'save_data_product(?:_table)?\s*\(\s*df_(\w+)', python_code)
        if save_match:
            source_table = f'df_{save_match.group(1)}'
            object_match = re.search(r'object_name\s*=\s*[\'"`](\w+)[\'"`]', python_code)
            target_name = object_match.group(1) if object_match else 'SavedTable'
            
            dependencies.append({
                'source': source_table,
                'target': target_name,
                'type': 'save',
                'file': file_name
            })
        
        return dependencies
    
    def parse_standard_python(self, python_code: str, file_name: str) -> List[Dict[str, Any]]:
        """Parse standard Python patterns"""
        dependencies = []
        lines = python_code.split('\n')
        
        for line in lines:
            line = line.strip()
            
            # pd.read_csv
            match = re.search(r'(\w+)\s*=\s*pd\.read_csv\s*\(\s*[\'"`]([^\'"`]+)[\'"`]', line)
            if match:
                target = match.group(1)
                source = Path(match.group(2)).stem
                dependencies.append({
                    'source': source,
                    'target': target,
                    'type': 'read',
                    'file': file_name
                })
            
            # pd.read_sql
            match = re.search(r'(\w+)\s*=\s*pd\.read_sql\s*\(.*[\'"`].*FROM\s+(\w+).*[\'"`]', line, re.IGNORECASE)
            if match:
                dependencies.append({
                    'source': match.group(2),
                    'target': match.group(1),
                    'type': 'read',
                    'file': file_name
                })
            
            # to_sql
            match = re.search(r'(\w+)\.to_sql\s*\(\s*[\'"`]([^\'"`]+)[\'"`]', line)
            if match:
                dependencies.append({
                    'source': match.group(1),
                    'target': match.group(2),
                    'type': 'save',
                    'file': file_name
                })
            
            # merge
            match = re.search(r'(\w+)\s*=\s*pd\.merge\s*\(\s*(\w+)\s*,\s*(\w+)', line)
            if match:
                dependencies.append({
                    'source': match.group(2),
                    'target': match.group(1),
                    'type': 'merge',
                    'file': file_name
                })
                dependencies.append({
                    'source': match.group(3),
                    'target': match.group(1),
                    'type': 'merge',
                    'file': file_name
                })
        
        return dependencies
    
    def parse_sql_content(self, sql_content: str, file_name: str) -> List[Dict[str, Any]]:
        """Parse SQL content for dependencies"""
        dependencies = []
        statements = [s.strip() for s in sql_content.split(';') if s.strip()]
        
        for statement in statements:
            # CREATE TABLE AS SELECT
            match = re.search(r'CREATE\s+TABLE\s+(\w+)\s+AS\s+SELECT[\s\S]*?FROM\s+([\w\s,]+)', statement, re.IGNORECASE)
            if match:
                target = match.group(1)
                sources = [s.strip() for s in match.group(2).split(',')]
                for source in sources:
                    if source:
                        dependencies.append({
                            'source': source,
                            'target': target,
                            'type': 'create',
                            'file': file_name
                        })
            
            # INSERT INTO
            match = re.search(r'INSERT\s+INTO\s+(\w+)[\s\S]*?FROM\s+([\w\s,]+)', statement, re.IGNORECASE)
            if match:
                target = match.group(1)
                sources = [s.strip() for s in match.group(2).split(',')]
                for source in sources:
                    if source:
                        dependencies.append({
                            'source': source,
                            'target': target,
                            'type': 'insert',
                            'file': file_name
                        })
        
        return dependencies
    
    def create_lineage_graph(self, dependencies: List[Dict[str, Any]], metadata: Dict[str, Any]) -> Dict[str, Any]:
        """Create lineage graph from dependencies"""
        nodes_map = {}
        links = []
        
        # Create nodes
        for dep in dependencies:
            if dep['source'] not in nodes_map:
                nodes_map[dep['source']] = {
                    'id': dep['source'],
                    'upstream': [],
                    'downstream': [],
                    'level': 0,
                    'files': set()
                }
            
            if dep['target'] not in nodes_map:
                nodes_map[dep['target']] = {
                    'id': dep['target'],
                    'upstream': [],
                    'downstream': [],
                    'level': 0,
                    'files': set()
                }
            
            nodes_map[dep['target']]['upstream'].append(dep['source'])
            nodes_map[dep['source']]['downstream'].append(dep['target'])
            nodes_map[dep['source']]['files'].add(dep['file'])
            nodes_map[dep['target']]['files'].add(dep['file'])
            
            links.append({
                'source': dep['source'],
                'target': dep['target'],
                'type': dep['type'],
                'file': dep['file']
            })
        
        nodes = list(nodes_map.values())
        for node in nodes:
            node['files'] = list(node['files'])
        
        self.calculate_levels(nodes)
        
        metadata['nodes_count'] = len(nodes)
        metadata['links_count'] = len(links)
        
        return {
            'nodes': nodes,
            'links': links,
            'metadata': metadata
        }
    
    def calculate_levels(self, nodes: List[Dict[str, Any]]) -> None:
        """Calculate node levels using topological sort"""
        visited = set()
        sources = [n for n in nodes if len(n['upstream']) == 0]
        for n in sources:
            n['level'] = 0
        
        queue = sources[:]
        
        while queue:
            current = queue.pop(0)
            if current['id'] in visited:
                continue
            visited.add(current['id'])
            
            for downstream_id in current['downstream']:
                downstream = next((n for n in nodes if n['id'] == downstream_id), None)
                if downstream:
                    new_level = current['level'] + 1
                    if new_level > downstream['level']:
                        downstream['level'] = new_level
                    if downstream_id not in visited:
                        queue.append(downstream)

    async def _update_progress(self, analysis_id: str, progress: int, message: str) -> None:
        """Update analysis progress"""
        try:
            if redis_client:
                redis_client.hset(f"analysis:{analysis_id}", mapping={
                    'progress': progress,
                    'message': message,
                    'updated_at': datetime.utcnow().isoformat()
                })
            else:
                memory_status[analysis_id] = {
                    'progress': progress,
                    'message': message,
                    'updated_at': datetime.utcnow().isoformat()
                }
        except Exception as e:
            logger.warning(f"Progress update failed for {analysis_id}: {str(e)}")

# Initialize analyzer
analyzer = ProductionDataLineageAnalyzer()

# FastAPI app
app = FastAPI(
    title="Data Lineage API - Production",
    version="2.0.0",
    description="Production-ready data lineage analysis with GitHub integration"
)

# Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Authentication endpoints
@app.post("/api/register", response_model=UserResponse)
async def register_user(user: UserCreate, db: Session = Depends(get_db)):
    """Register a new user"""
    existing_user = db.query(User).filter(
        (User.email == user.email) | (User.username == user.username)
    ).first()
    
    if existing_user:
        raise HTTPException(status_code=400, detail="User already exists")
    
    hashed_password = pwd_context.hash(user.password)
    db_user = User(
        email=user.email,
        username=user.username,
        hashed_password=hashed_password
    )
    
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    
    return UserResponse(
        id=str(db_user.id),
        email=db_user.email,
        username=db_user.username,
        is_active=db_user.is_active,
        created_at=db_user.created_at
    )

@app.post("/api/token", response_model=Token)
async def login_user(username: str, password: str, db: Session = Depends(get_db)):
    """Login and get access token"""
    user = db.query(User).filter(
        (User.username == username) | (User.email == username)
    ).first()
    
    if not user or not pwd_context.verify(password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = jwt.encode(
        {"sub": str(user.id), "exp": datetime.utcnow() + access_token_expires},
        SECRET_KEY,
        algorithm=ALGORITHM
    )
    
    return {"access_token": access_token, "token_type": "bearer"}

# Analysis endpoints
@app.post("/api/analyze", response_model=AnalysisResponse)
async def analyze_lineage(
    request: AnalysisRequest,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Start lineage analysis"""
    job = AnalysisJob(
        user_id=current_user.id,
        source_type=request.source_type,
        config=request.config,
        status="pending"
    )
    
    db.add(job)
    db.commit()
    db.refresh(job)
    
    background_tasks.add_task(run_analysis_task, str(job.id), request)
    
    return AnalysisResponse(
        id=str(job.id),
        status="pending",
        message="Analysis queued for processing",
        created_at=job.created_at
    )

async def run_analysis_task(job_id: str, request: AnalysisRequest):
    """Run analysis in background task"""
    start_time = time.time()
    db = SessionLocal()
    
    try:
        job = db.query(AnalysisJob).filter(AnalysisJob.id == job_id).first()
        if not job:
            return
        
        job.status = "running"
        job.progress = 5
        job.message = "Starting analysis..."
        db.commit()
        
        if request.source_type == 'github':
            config = GitHubConfig(**request.config)
            result = await analyzer.analyze_github_repo(config, job_id)
        elif request.source_type == 'directory':
            config = DirectoryConfig(**request.config)
            dependencies, metadata = await analyzer.analyze_directory(
                config.path, config.recursive
            )
            metadata['analyzed_at'] = datetime.utcnow().isoformat()
            result = analyzer.create_lineage_graph(dependencies, metadata)
        else:
            raise ValueError(f"Unsupported source type: {request.source_type}")
        
        # Store results
        job.results = result
        job.status = "completed"
        job.progress = 100
        job.message = "Analysis completed successfully"
        job.completed_at = datetime.utcnow()
        db.commit()
        
    except Exception as e:
        logger.error(f"Analysis failed for job {job_id}: {str(e)}")
        job.status = "failed"
        job.progress = 0
        job.error = str(e)
        job.message = f"Analysis failed: {str(e)}"
        db.commit()
    finally:
        db.close()

@app.get("/api/analysis/{job_id}/status")
async def get_analysis_status(
    job_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get analysis status"""
    job = db.query(AnalysisJob).filter(
        AnalysisJob.id == job_id,
        AnalysisJob.user_id == current_user.id
    ).first()
    
    if not job:
        raise HTTPException(status_code=404, detail="Analysis not found")
    
    return {
        "status": job.status,
        "progress": job.progress,
        "message": job.message,
        "error": job.error,
        "created_at": job.created_at,
        "updated_at": job.updated_at,
        "completed_at": job.completed_at
    }

@app.get("/api/analysis/{job_id}/results")
async def get_analysis_results(
    job_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get analysis results"""
    job = db.query(AnalysisJob).filter(
        AnalysisJob.id == job_id,
        AnalysisJob.user_id == current_user.id
    ).first()
    
    if not job:
        raise HTTPException(status_code=404, detail="Analysis not found")
    
    if job.status != "completed" or not job.results:
        raise HTTPException(status_code=404, detail="Results not available")
    
    return job.results

@app.get("/api/analysis")
async def list_analyses(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    skip: int = 0,
    limit: int = 10
):
    """List user's analyses"""
    analyses = db.query(AnalysisJob).filter(
        AnalysisJob.user_id == current_user.id
    ).offset(skip).limit(limit).all()
    
    return [
        {
            "id": str(job.id),
            "source_type": job.source_type,
            "status": job.status,
            "progress": job.progress,
            "message": job.message,
            "created_at": job.created_at,
            "completed_at": job.completed_at
        }
        for job in analyses
    ]

@app.delete("/api/analysis/{job_id}")
async def delete_analysis(
    job_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Delete analysis"""
    job = db.query(AnalysisJob).filter(
        AnalysisJob.id == job_id,
        AnalysisJob.user_id == current_user.id
    ).first()
    
    if not job:
        raise HTTPException(status_code=404, detail="Analysis not found")
    
    db.delete(job)
    db.commit()
    
    return {"message": "Analysis deleted"}

# Public endpoints (no auth required)
@app.post("/analyze")
async def public_analyze_lineage(request: AnalysisRequest, background_tasks: BackgroundTasks):
    """Public analysis endpoint (for demo purposes)"""
    analysis_id = f"{request.source_type}_{str(uuid.uuid4())[:8]}"
    
    if redis_client:
        redis_client.hset(f"analysis:{analysis_id}", mapping={
            'status': 'started',
            'progress': 0,
            'message': 'Starting analysis...',
            'started_at': datetime.utcnow().isoformat()
        })
    else:
        memory_status[analysis_id] = {
            'status': 'started',
            'progress': 0,
            'message': 'Starting analysis...',
            'started_at': datetime.utcnow().isoformat()
        }
    
    background_tasks.add_task(run_public_analysis, analysis_id, request)
    
    return {
        'analysis_id': analysis_id,
        'status': 'started',
        'message': 'Analysis started. Use /status/{analysis_id} to check progress.'
    }

async def run_public_analysis(analysis_id: str, request: AnalysisRequest):
    """Run public analysis in background task"""
    try:
        if redis_client:
            redis_client.hset(f"analysis:{analysis_id}", mapping={
                'status': 'running',
                'progress': 10,
                'message': 'Analyzing files...'
            })
        else:
            memory_status[analysis_id].update({
                'status': 'running',
                'progress': 10,
                'message': 'Analyzing files...'
            })
        
        if request.source_type == 'github':
            config = GitHubConfig(**request.config)
            result = await analyzer.analyze_github_repo(config, analysis_id)
        elif request.source_type == 'directory':
            config = DirectoryConfig(**request.config)
            dependencies, metadata = await analyzer.analyze_directory(
                config.path, config.recursive
            )
            metadata['analyzed_at'] = datetime.utcnow().isoformat()
            result = analyzer.create_lineage_graph(dependencies, metadata)
        else:
            raise ValueError(f"Unsupported source type: {request.source_type}")
        
        # Store results
        if redis_client:
            redis_client.set(f"results:{analysis_id}", json.dumps(result, default=str), ex=3600)
            redis_client.hset(f"analysis:{analysis_id}", mapping={
                'status': 'completed',
                'progress': 100,
                'message': 'Analysis completed successfully',
                'completed_at': datetime.utcnow().isoformat()
            })
        else:
            memory_cache[analysis_id] = result
            memory_status[analysis_id].update({
                'status': 'completed',
                'progress': 100,
                'message': 'Analysis completed successfully',
                'completed_at': datetime.utcnow().isoformat()
            })
        
    except Exception as e:
        logger.error(f"Public analysis failed for {analysis_id}: {str(e)}")
        if redis_client:
            redis_client.hset(f"analysis:{analysis_id}", mapping={
                'status': 'failed',
                'progress': 0,
                'error': str(e),
                'message': f'Analysis failed: {str(e)}',
                'failed_at': datetime.utcnow().isoformat()
            })
        else:
            memory_status[analysis_id].update({
                'status': 'failed',
                'progress': 0,
                'error': str(e),
                'message': f'Analysis failed: {str(e)}',
                'failed_at': datetime.utcnow().isoformat()
            })

@app.get("/status/{analysis_id}")
async def get_public_analysis_status(analysis_id: str):
    """Get public analysis status"""
    if redis_client:
        status_data = redis_client.hgetall(f"analysis:{analysis_id}")
        if not status_data:
            raise HTTPException(status_code=404, detail="Analysis not found")
        return status_data
    else:
        if analysis_id not in memory_status:
            raise HTTPException(status_code=404, detail="Analysis not found")
        return memory_status[analysis_id]

@app.get("/results/{analysis_id}")
async def get_public_analysis_results(analysis_id: str):
    """Get public analysis results"""
    if redis_client:
        results_data = redis_client.get(f"results:{analysis_id}")
        if not results_data:
            raise HTTPException(status_code=404, detail="Results not found")
        return json.loads(results_data)
    else:
        if analysis_id not in memory_cache:
            raise HTTPException(status_code=404, detail="Results not found")
        return memory_cache[analysis_id]

# Health and monitoring endpoints
@app.get("/health")
async def health_check():
    """Health check with database connectivity"""
    db = SessionLocal()
    try:
        db.execute("SELECT 1")
        db_status = "healthy"
    except Exception as e:
        db_status = f"unhealthy: {str(e)}"
    finally:
        db.close()
    
    try:
        if redis_client:
            redis_client.ping()
            redis_status = "healthy"
        else:
            redis_status = "not configured"
    except Exception as e:
        redis_status = f"unhealthy: {str(e)}"
    
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "database": db_status,
        "redis": redis_status
    }

# Serve static files (frontend)
try:
    app.mount("/", StaticFiles(directory="static", html=True), name="static")
except RuntimeError:
    logger.warning("Static directory not found - serving API only")
    
    @app.get("/")
    async def root():
        return {
            "message": "Data Lineage API",
            "docs": "/docs",
            "health": "/health"
        }

if __name__ == "__main__":
    import uvicorn
    # Create tables on startup
    create_tables()
    uvicorn.run(app, host="0.0.0.0", port=8000)
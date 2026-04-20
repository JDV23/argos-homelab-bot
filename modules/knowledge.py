"""
ARGOS v2.0 — Base de Conocimiento Local
Búsqueda por palabras clave en documentos técnicos
Sin compilación, funciona en ARM64
"""
import os
import json
import re
from datetime import datetime

KNOWLEDGE_DIR = os.environ.get("KNOWLEDGE_DIR", "/media/data/argos-knowledge")
INDEX_FILE = "/app/state/knowledge_index.json"

def _load_index() -> dict:
    try:
        if os.path.exists(INDEX_FILE):
            with open(INDEX_FILE) as f:
                return json.load(f)
    except:
        pass
    return {"documents": []}

def _save_index(index: dict):
    os.makedirs("/app/state", exist_ok=True)
    with open(INDEX_FILE, "w") as f:
        json.dump(index, f, indent=2, ensure_ascii=False)

def index_document(filename: str, content: str, category: str = "general"):
    """Indexa un documento dividiéndolo en chunks"""
    index = _load_index()
    
    # Dividir en chunks de ~500 palabras
    words = content.split()
    chunk_size = 500
    chunks = []
    for i in range(0, len(words), chunk_size):
        chunk = " ".join(words[i:i+chunk_size])
        chunks.append(chunk)
    
    # Remover documentos anteriores del mismo archivo
    index["documents"] = [d for d in index["documents"] if d["filename"] != filename]
    
    for i, chunk in enumerate(chunks):
        index["documents"].append({
            "filename": filename,
            "category": category,
            "chunk_id": i,
            "content": chunk,
            "keywords": _extract_keywords(chunk),
            "indexed_at": datetime.now().isoformat()
        })
    
    _save_index(index)
    return len(chunks)

def _extract_keywords(text: str) -> list:
    """Extrae palabras clave relevantes del texto"""
    text_lower = text.lower()
    # Remover palabras comunes
    stopwords = {"de","la","el","en","y","a","que","es","se","no","lo","un","una",
                 "por","con","para","del","al","las","los","su","le","si","me","ya",
                 "the","is","in","it","of","to","and","a","an","for","with","this"}
    words = re.findall(r'\b[a-záéíóúñ]{4,}\b', text_lower)
    keywords = [w for w in words if w not in stopwords]
    # Retornar las más frecuentes
    freq = {}
    for w in keywords:
        freq[w] = freq.get(w, 0) + 1
    return sorted(freq, key=freq.get, reverse=True)[:20]

def search_knowledge(query: str, max_results: int = 3) -> str:
    """Busca en la base de conocimiento"""
    index = _load_index()
    if not index["documents"]:
        return ""
    
    query_words = set(re.findall(r'\b[a-záéíóúñ]{3,}\b', query.lower()))
    
    scored = []
    for doc in index["documents"]:
        keywords = set(doc.get("keywords", []))
        content_lower = doc["content"].lower()
        
        # Score por keywords
        keyword_score = len(query_words & keywords) * 2
        # Score por presencia directa en contenido
        content_score = sum(1 for w in query_words if w in content_lower)
        total_score = keyword_score + content_score
        
        if total_score > 0:
            scored.append((total_score, doc))
    
    if not scored:
        return ""
    
    scored.sort(key=lambda x: x[0], reverse=True)
    top = scored[:max_results]
    
    result = "📚 CONOCIMIENTO RELEVANTE:\n\n"
    for score, doc in top:
        result += f"[{doc['category']} — {doc['filename']}]\n"
        result += doc["content"][:600] + "...\n\n"
    
    return result

def load_text_file(filepath: str, category: str = "general") -> str:
    """Carga e indexa un archivo de texto"""
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        filename = os.path.basename(filepath)
        chunks = index_document(filename, content, category)
        return f"✅ {filename} indexado — {chunks} secciones"
    except Exception as e:
        return f"❌ Error: {str(e)}"

def load_pdf_file(filepath: str, category: str = "general") -> str:
    """Carga e indexa un PDF"""
    try:
        import PyPDF2
        with open(filepath, "rb") as f:
            reader = PyPDF2.PdfReader(f)
            content = ""
            for page in reader.pages:
                content += page.extract_text() + "\n"
        filename = os.path.basename(filepath)
        chunks = index_document(filename, content, category)
        return f"✅ {filename} indexado — {chunks} secciones, {len(reader.pages)} páginas"
    except Exception as e:
        return f"❌ Error: {str(e)}"

def list_knowledge() -> str:
    """Lista documentos indexados"""
    index = _load_index()
    if not index["documents"]:
        return f"📚 Base de conocimiento vacía.\nAgrega archivos en {KNOWLEDGE_DIR}/"
    
    docs = {}
    for d in index["documents"]:
        key = d["filename"]
        if key not in docs:
            docs[key] = {"category": d["category"], "chunks": 0}
        docs[key]["chunks"] += 1
    
    result = f"📚 BASE DE CONOCIMIENTO — {len(docs)} documentos\n\n"
    for filename, info in docs.items():
        result += f"📄 {filename} ({info['category']}) — {info['chunks']} secciones\n"
    return result

def auto_index_knowledge_dir():
    """Indexa automáticamente todos los archivos en el directorio de conocimiento"""
    if not os.path.exists(KNOWLEDGE_DIR):
        os.makedirs(KNOWLEDGE_DIR, exist_ok=True)
        return
    
    results = []
    for filename in os.listdir(KNOWLEDGE_DIR):
        filepath = os.path.join(KNOWLEDGE_DIR, filename)
        
        # Detectar categoría por nombre de archivo
        category = "general"
        if any(k in filename.lower() for k in ["security","seguridad","owasp","cve","hack"]):
            category = "ciberseguridad"
        elif any(k in filename.lower() for k in ["network","red","tcp","vlan","router"]):
            category = "redes"
        elif any(k in filename.lower() for k in ["docker","container","compose","k8s"]):
            category = "docker"
        elif any(k in filename.lower() for k in ["linux","bash","shell","debian"]):
            category = "linux"
        elif any(k in filename.lower() for k in ["cloud","aws","azure","gcp"]):
            category = "cloud"
        elif any(k in filename.lower() for k in ["python","javascript","code","programming"]):
            category = "programacion"
        
        if filename.endswith(".txt") or filename.endswith(".md"):
            results.append(load_text_file(filepath, category))
        elif filename.endswith(".pdf"):
            results.append(load_pdf_file(filepath, category))
    
    return results

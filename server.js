const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const multer = require("multer");
const { v2: cloudinary } = require("cloudinary");
const streamifier = require("streamifier");
const supabase = require("./lib/db");

require("dotenv").config();

const HASH_ALGO = "sha256";
const SALT_BYTES = 16;
const HASH_ITERATIONS = 310000;
const KEY_LEN = 32;

const hashPassword = (password) => {
  const salt = crypto.randomBytes(SALT_BYTES).toString("hex");
  const derivedKey = crypto.pbkdf2Sync(password, salt, HASH_ITERATIONS, KEY_LEN, HASH_ALGO).toString("hex");
  return `${salt}:${derivedKey}`;
};

const verifyPassword = (password, stored) => {
  if (!stored) return false;
  if (!stored.includes(':')) {
    return password === stored;
  }
  const [salt, key] = stored.split(":");
  const derivedKey = crypto.pbkdf2Sync(password, salt, HASH_ITERATIONS, KEY_LEN, HASH_ALGO);
  return crypto.timingSafeEqual(Buffer.from(key, 'hex'), derivedKey);
};

const app = express();

app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const PORT = process.env.PORT || 4000;

// ================= CLOUDINARY =================

cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET,
});

// ================= MULTER =================

const upload = multer({
  storage: multer.memoryStorage(),
});

// ================= IMAGE UPLOAD FUNCTION =================

const uploadToCloudinary = (buffer) => {
  return new Promise((resolve, reject) => {
    const stream = cloudinary.uploader.upload_stream(
      {
        folder: "Foodverse",
      },
      (error, result) => {
        if (error) return reject(error);

        resolve(result);
      }
    );

    streamifier.createReadStream(buffer).pipe(stream);
  });
};

// ================= ADMIN SIGNUP =================
app.post("/", async (req, res) => {
  const { fullname, email, password } = req.body;

  if (!fullname || !email || !password) {
    return res.status(400).json({ error: "All fields are required" });
  }

  if (String(password).length < 8) {
    return res.status(400).json({ error: "Password must be at least 8 characters long" });
  }

  try {
    const { data: existing } = await supabase
      .from("admin_users")
      .select("id")
      .eq("email", email.toLowerCase())
      .single();

    if (existing) {
      return res.status(400).json({ message: "Email already exists" });
    }

    const hashedPassword = hashPassword(password);

    const { data, error } = await supabase
      .from("admin_users")
      .insert([{ fullname, email: email.toLowerCase(), password: hashedPassword }])
      .select()
      .single();

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    const { password: _, ...safe } = data;
    res.status(201).json({ message: "Signup successful", user: safe });
  } catch (err) {
    console.error("Signup Error: ", err);
    res.status(500).json({ error: "Internal server error" });
  }
});

// ================= ADMIN LOGIN =================
app.post("/login", async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ message: "Email and password are required" });
  }

  try {
    const { data, error } = await supabase
      .from("admin_users")
      .select("*")
      .eq("email", email.toLowerCase())
      .single();

    if (error || !data) {
      return res.status(404).json({ message: "User not found" });
    }

    if (!verifyPassword(password, data.password)) {
      return res.status(401).json({ message: "Incorrect password" });
    }

    if (!data.password.includes(':')) {
      const updatedHash = hashPassword(password);
      await supabase
        .from("admin_users")
        .update({ password: updatedHash })
        .eq("id", data.id);
    }

    const { password: _, ...userWithoutPassword } = data;
    res.status(200).json({ message: "Login successful", user: userWithoutPassword });
  } catch (err) {
    console.error("Login Error: ", err);
    res.status(500).json({ error: "Internal server error" });
  }
});

// ================= UPDATE ADMIN SETTINGS =================
app.put("/admin_users/:id", async (req, res) => {
  const { fullname, email, password, currentPassword } = req.body;
  const { id } = req.params;

  if (!id) {
    return res.status(400).json({ message: "User ID is required" });
  }

  if (!fullname && !email && !password) {
    return res.status(400).json({ message: "No changes provided" });
  }

  try {
    const { data: existing, error: fetchError } = await supabase
      .from("admin_users")
      .select("*")
      .eq("id", id)
      .single();

    if (fetchError || !existing) {
      return res.status(404).json({ message: "Admin user not found" });
    }

    if (currentPassword && !verifyPassword(currentPassword, existing.password)) {
      return res.status(401).json({ message: "Current password is incorrect" });
    }

    const updates = {};
    if (fullname && fullname.trim()) updates.fullname = fullname.trim();
    if (email && email.trim()) updates.email = email.toLowerCase().trim();
    if (password) updates.password = hashPassword(password);

    if (updates.email && updates.email !== existing.email) {
      const { data: duplicate, error: duplicateError } = await supabase
        .from("admin_users")
        .select("id")
        .eq("email", updates.email)
        .neq("id", id)
        .single();

      if (duplicate && !duplicateError) {
        return res.status(400).json({ message: "Email is already in use" });
      }
    }

    const { data, error } = await supabase
      .from("admin_users")
      .update(updates)
      .eq("id", id)
      .select()
      .single();

    if (error) {
      return res.status(400).json({ message: error.message });
    }

    const { password: _, ...safe } = data;
    res.status(200).json({ message: "Settings updated successfully", user: safe });
  } catch (err) {
    console.error("Update Admin Settings Error: ", err);
    res.status(500).json({ error: "Internal server error" });
  }
});

// ================= POST PRODUCT =================
app.post("/products", upload.single("image"), async (req, res) => {
  try {
    const {
      name,
      desc,
      category,
      price,
      stock,
      status,
      featured,
    } = req.body;

    if (!req.file) {
      return res.status(400).json({
        message: "Please upload an image",
      });
    }

    const uploadedImage = await uploadToCloudinary(req.file.buffer);

    const image = uploadedImage.secure_url;

    const { data, error } = await supabase
      .from("products")
      .insert([
        {
          name,
          desc,
          category,
          price: Number(price),
          stock: Number(stock),
          status,
          featured: featured === "true",
          image,
        },
      ])
      .select();

    if (error) {
      return res.status(400).json({
        message: error.message,
      });
    }

    res.status(201).json({
      message: "Product added successfully",
      product: data,
    });
  } catch (err) {
    res.status(500).json({
      message: err.message,
    });
  }
});

// ================= GET PRODUCTS =================
app.get("/getproducts", async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("products")
      .select("*");
    if (error) {
      return res.status(400).json({
        message: error.message,
      });
    }

    res.status(200).json(data);
  } catch (err) {
    res.status(500).json({
      message: err.message,
    });
  }
});

// ================= DELETE PRODUCT =================
app.delete("/deleteproducts/:id" , async(req,res)=>{
  const id = req.params.id;
  try{
    const { data, error } = await supabase
      .from("products")
      .delete()
      .eq("id", id)
      .select();

    if (error) {
      return res.status(400).json({ message: error.message });
    }
    res.json(data);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// ================= UPDATE PRODUCT =================
app.put(
  "/updateproduct/:id",
  upload.single("image"),
  async (req, res) => {
    try {
      const id = req.params.id;

      const {
        name,
        desc,
        category,
        price,
        stock,
        status,
        featured,
      } = req.body;

      let updateData = {
        name,
        desc,
        category,
        price: Number(price),
        stock: Number(stock),
        status,
        featured: featured === "true",
      };

      if (req.file) {
        const uploadedImage = await uploadToCloudinary(req.file.buffer);

        updateData.image = uploadedImage.secure_url;
      }

      const { data, error } = await supabase
        .from("products")
        .update(updateData)
        .eq("id", id)
        .select();

      if (error) {
        return res.status(400).json({
          message: error.message,
        });
      }

      res.json({
        message: "Product updated successfully",
        product: data,
      });

    } catch (err) {
      res.status(500).json({
        message: err.message,
      });
    }
  }
);

// ==========================================================
// ==================== CATEGORIES CRUD =====================
// ==========================================================

// CREATE NEW CATEGORY
app.post("/categories", upload.single("image"), async (req, res) => {
  try {
    const { name, description, displayOrder, status } = req.body;

    if (!req.file) {
      return res.status(400).json({ message: "Please upload an image" });
    }

    const uploadedImage = await uploadToCloudinary(req.file.buffer);
    const imageUrl = uploadedImage.secure_url;

    const { data, error } = await supabase
      .from("categories")
      .insert([
        {
          name,
          description,
          displayOrder: Number(displayOrder) || 1,
          status: status || "Active",
          imageUrl,
        },
      ])
      .select();

    if (error) {
      return res.status(400).json({ message: error.message });
    }

    res.status(201).json({
      message: "Category added successfully",
      category: data,
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// GET CATEGORIES
app.get("/getcategories", async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("categories")
      .select("*")
      .order("displayOrder", { ascending: true }); // Standard layout sorting sequence

    if (error) {
      return res.status(400).json({ message: error.message });
    }

    res.status(200).json(data);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// UPDATE CATEGORY (Handles inline sorting orders or name changes)
app.put("/updatecategory/:id", upload.single("image"), async (req, res) => {
  try {
    const id = req.params.id;
    const { name, description, displayOrder, status } = req.body;

    let updateData = {};
    if (name !== undefined) updateData.name = name;
    if (description !== undefined) updateData.description = description;
    if (displayOrder !== undefined) updateData.displayOrder = Number(displayOrder);
    if (status !== undefined) updateData.status = status;

    if (req.file) {
      const uploadedImage = await uploadToCloudinary(req.file.buffer);
      updateData.imageUrl = uploadedImage.secure_url;
    }

    const { data, error } = await supabase
      .from("categories")
      .update(updateData)
      .eq("id", id)
      .select();

    if (error) {
      return res.status(400).json({ message: error.message });
    }

    res.json({
      message: "Category updated successfully",
      category: data,
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// DELETE CATEGORY
app.delete("/deletecategory/:id", async (req, res) => {
  const id = req.params.id;
  try {
    const { data, error } = await supabase
      .from("categories")
      .delete()
      .eq("id", id)
      .select();

    if (error) {
      return res.status(400).json({ message: error.message });
    }

    res.json({
      message: "Category deleted successfully",
      category: data,
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// Inside your backend index.js/server.js
app.get('/api/admin/orders', async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('orders')
      .select('*')
      .order('created_at', { ascending: false });

    if (error) throw error;
    res.json(data);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Add this to your backend index.js/server.js
app.put('/api/admin/orders/:id', async (req, res) => {
  const { id } = req.params;
  const { status } = req.body;

  try {
    const { data, error } = await supabase
      .from('orders')
      .update({ payment_status: status })
      .eq('id', id)
      .select();

    if (error) throw error;
    res.json({ message: "Order updated successfully", data });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});


// ================= DELIVERY PARTNERS CRUD =================

app.get('/delivery', async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('delivery_partners')
      .select('*')
      .order('created_at', { ascending: false });
    if (error) throw error;
    res.json(data);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/delivery', async (req, res) => {
  const { name, phone, email, vehicle, status, zone } = req.body;
  if (!name || !phone || !email) return res.status(400).json({ error: 'Name, phone and email are required' });
  try {
    const { data, error } = await supabase
      .from('delivery_partners')
      .insert([{ name, phone, email, vehicle: vehicle || 'Motorcycle', status: status || 'Active', zone }])
      .select()
      .single();
    if (error) throw error;
    res.status(201).json(data);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/delivery/:id', async (req, res) => {
  const { id } = req.params;
  const { name, phone, email, vehicle, status, zone } = req.body;
  try {
    const { data, error } = await supabase
      .from('delivery_partners')
      .update({ name, phone, email, vehicle, status, zone })
      .eq('id', id)
      .select()
      .single();
    if (error) throw error;
    res.json(data);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/delivery/:id', async (req, res) => {
  const { id } = req.params;
  try {
    const { error } = await supabase.from('delivery_partners').delete().eq('id', id);
    if (error) throw error;
    res.json({ message: 'Delivery partner deleted' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ================= OFFERS CRUD =================

app.get('/offers', async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('offers')
      .select('*')
      .order('created_at', { ascending: false });
    if (error) throw error;
    res.json(data);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/offers', async (req, res) => {
  const { title, code, discount_type, discount_value, min_order, status, expires_at } = req.body;
  if (!title || !code || !discount_value) return res.status(400).json({ error: 'Title, code and discount value are required' });
  try {
    const { data, error } = await supabase
      .from('offers')
      .insert([{ title, code: code.toUpperCase(), discount_type, discount_value: Number(discount_value), min_order: Number(min_order) || 0, status: status || 'Active', expires_at }])
      .select()
      .single();
    if (error) throw error;
    res.status(201).json(data);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/offers/:id', async (req, res) => {
  const { id } = req.params;
  const { title, code, discount_type, discount_value, min_order, status, expires_at } = req.body;
  try {
    const { data, error } = await supabase
      .from('offers')
      .update({ title, code: code?.toUpperCase(), discount_type, discount_value: Number(discount_value), min_order: Number(min_order), status, expires_at })
      .eq('id', id)
      .select()
      .single();
    if (error) throw error;
    res.json(data);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/offers/:id', async (req, res) => {
  const { id } = req.params;
  try {
    const { error } = await supabase.from('offers').delete().eq('id', id);
    if (error) throw error;
    res.json({ message: 'Offer deleted' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ================= BLOG POSTS CRUD =================

app.get('/blog', async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('blog_posts')
      .select('*')
      .order('created_at', { ascending: false });
    if (error) throw error;
    res.json(data);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/blog', async (req, res) => {
  const { title, category, excerpt, status } = req.body;
  if (!title || !excerpt) return res.status(400).json({ error: 'Title and excerpt are required' });
  try {
    const { data, error } = await supabase
      .from('blog_posts')
      .insert([{ title, category, excerpt, status: status || 'Draft', author: 'Admin' }])
      .select()
      .single();
    if (error) throw error;
    res.status(201).json(data);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/blog/:id', async (req, res) => {
  const { id } = req.params;
  const { title, category, excerpt, status } = req.body;
  try {
    const { data, error } = await supabase
      .from('blog_posts')
      .update({ title, category, excerpt, status })
      .eq('id', id)
      .select()
      .single();
    if (error) throw error;
    res.json(data);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/blog/:id', async (req, res) => {
  const { id } = req.params;
  try {
    const { error } = await supabase.from('blog_posts').delete().eq('id', id);
    if (error) throw error;
    res.json({ message: 'Post deleted successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ================= REVIEWS CRUD =================

app.get('/reviews', async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('reviews')
      .select('*')
      .order('created_at', { ascending: false });
    if (error) throw error;
    res.json(data);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/reviews/:id', async (req, res) => {
  const { id } = req.params;
  const { status } = req.body;
  try {
    const { data, error } = await supabase
      .from('reviews')
      .update({ status })
      .eq('id', id)
      .select()
      .single();
    if (error) throw error;
    res.json(data);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/reviews/:id', async (req, res) => {
  const { id } = req.params;
  try {
    const { error } = await supabase.from('reviews').delete().eq('id', id);
    if (error) throw error;
    res.json({ message: 'Review deleted successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ================= GET CUSTOMERS =================
app.get("/getcustomers", async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("cus_signup")
      .select("id, full_name, email, role");

    if (error) {
      console.error(error);
      return res.status(400).json({
        success: false,
        message: error.message,
      });
    }

    res.status(200).json(data);
  } catch (err) {
    console.error(err);

    res.status(500).json({
      success: false,
      message: err.message,
    });
  }
});
// ================= SERVER =================

app.listen(PORT, () => {
  console.log(`Server running on http://127.0.0.1:${PORT}`);
});
package main

import (
	"context"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	fgaclient "github.com/openfga/go-sdk/client"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

var jwtSecret = []byte("mysecret")
var fgaClient *fgaclient.OpenFgaClient

type User struct {
	Username string `json:"username"`
	Email    string `json:"email"`
}

type FileRecord struct {
	ID       string `json:"id" bson:"_id"`
	Filename string `json:"filename" bson:"filename"`
}

var filesCollection *mongo.Collection

func init() {
	// initialize MongoDB
	mongoURL := "mongodb+srv://...."
	client, _ := mongo.Connect(options.Client().ApplyURI(mongoURL))
	filesCollection = client.Database("api").Collection("Files")

	// initialize OpenFGA client
	var err error
	fgaClient, err = fgaclient.NewSdkClient(&fgaclient.ClientConfiguration{
		ApiUrl:  "http://localhost:8080",
		StoreId: "01K7J7Y4NTKW4W2RJNG6HRTQC1", 
		AuthorizationModelId: "01K7J8F5X3EKXPPZ931M2ZKNW8", 
	})
	if err != nil {
		fgaClient = nil
	}
}

// auth middleware - sets user if token is valid, continues either way
func authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			c.Next()
			return
		}

		parts := strings.Split(authHeader, "Bearer ")
		if len(parts) != 2 {
			c.Next()
			return
		}

		token, err := jwt.Parse(strings.TrimSpace(parts[1]), func(token *jwt.Token) (interface{}, error) {
			return jwtSecret, nil
		})

		if err == nil && token.Valid {
			if claims, ok := token.Claims.(jwt.MapClaims); ok {
				c.Set("user", User{
					Username: claims["username"].(string),
					Email:    claims["email"].(string),
				})
			}
		}

		c.Next()
	}
}



func createFileRecord(file FileRecord) error {
	_, err := filesCollection.InsertOne(context.Background(), file)
	return err
}

func getAllFileRecords() ([]FileRecord, error) {
	var files []FileRecord
	cursor, err := filesCollection.Find(context.Background(), bson.M{})
	if err != nil {
		return nil, err
	}
	defer cursor.Close(context.Background())
	cursor.All(context.Background(), &files)
	return files, nil
}

func getFileRecordById(id string) (*FileRecord, error) {
	var file FileRecord
	err := filesCollection.FindOne(context.Background(), bson.M{"_id": id}).Decode(&file)
	if err != nil {
		return nil, err
	}
	return &file, nil
}

func getFiles(c *gin.Context) {
	userVal, exists := c.Get("user")
	if !exists {
		c.JSON(401, gin.H{"error": "Please login"})
		return
	}

	user := userVal.(User)
	
	// Use OpenFGA SDK 
	if fgaClient != nil {
		body := fgaclient.ClientListObjectsRequest{
			User:     "user:" + user.Username,
			Relation: "can_view",
			Type:     "file",
		}

		allowedFiles, err := fgaClient.ListObjects(context.Background()).Body(body).Execute()
		if err != nil {
			c.JSON(500, gin.H{"error": "Failed to get allowed files"})
			return
		}

		// Extract file IDs from objects 
		var allowedFileIds []string
		for _, obj := range allowedFiles.Objects {
			parts := strings.Split(obj, ":")
			if len(parts) == 2 {
				allowedFileIds = append(allowedFileIds, parts[1])
			}
		}

		// Only fetch allowed files from database (much more efficient!)
		var allowed []FileRecord
		if len(allowedFileIds) > 0 {
			// Use MongoDB $in operator to fetch only allowed files
			filter := bson.M{"_id": bson.M{"$in": allowedFileIds}}
			cursor, err := filesCollection.Find(context.Background(), filter)
			if err == nil {
				defer cursor.Close(context.Background())
				cursor.All(context.Background(), &allowed)
			}
		}

		c.JSON(200, gin.H{"files": allowed})
	} else {
		// Fallback when OpenFGA not configured
		files, _ := getAllFileRecords()
		c.JSON(200, gin.H{"files": files})
	}
}

func shareFile(c *gin.Context) {
	userVal, exists := c.Get("user")
	if !exists {
		c.JSON(401, gin.H{"error": "Please login"})
		return
	}

	user := userVal.(User)
	var req struct {
		ID       string `json:"id"` // file id
		Username string `json:"username"` // username to which we need to associate that file
	}
	c.ShouldBindJSON(&req)

	// SECURITY CHECK: Verify the current user can edit access of this file
	if fgaClient != nil {
		// Check if user has permission to edit access (can_edit file acces permission)
		checkBody := fgaclient.ClientCheckRequest{
			User:     "user:" + user.Username,
			Relation: "can_edit",
			Object:   "file:" + req.ID,
		}

		checkResp, err := fgaClient.Check(context.Background()).Body(checkBody).Execute()
		if err != nil {
			c.JSON(500, gin.H{"error": "Failed to verify permissions"})
			return
		}

		if checkResp.Allowed == nil || !*checkResp.Allowed {
			c.JSON(403, gin.H{"error": "You don't have permission to edit access for this file"})
			return
		}

		// If authorized, create the viewer relationship
		body := fgaclient.ClientWriteRequest{
			Writes: []fgaclient.ClientTupleKey{{
				User:     "user:" + req.Username,
				Relation: "viewer",
				Object:   "file:" + req.ID,
			}},
		}

		_, err = fgaClient.Write(context.Background()).Body(body).Execute()
		if err != nil {
			c.JSON(500, gin.H{"error": "Failed to share file"})
			return
		}
	}

	c.JSON(200, gin.H{"message": "Access Added"})
}

func createFile(c *gin.Context) {
	userVal, exists := c.Get("user")
	if !exists {
		c.JSON(401, gin.H{"error": "Please login"})
		return
	}

	user := userVal.(User)
	var req struct {
		ID       string `json:"id"` // file id
		Filename string `json:"filename"`
	}
	c.ShouldBindJSON(&req)

	existingFile, _ := getFileRecordById(req.ID)
	if existingFile != nil {
		c.JSON(400, gin.H{"error": "file with id " + req.ID + " already exists!"})
		return
	}

	createFileRecord(FileRecord{ID: req.ID, Filename: req.Filename})
	
	// Use OpenFGA SDK 
	if fgaClient != nil {
		body := fgaclient.ClientWriteRequest{
			Writes: []fgaclient.ClientTupleKey{{
				User:     "user:" + user.Username,
				Relation: "owner",
				Object:   "file:" + req.ID,
			}},
		}

		_, err := fgaClient.Write(context.Background()).Body(body).Execute()
		if err != nil {
			c.JSON(500, gin.H{"error": "Failed to set file ownership"})
			return
		}
	}

	c.JSON(201, gin.H{"message": "File created success!"})
}

func signup(c *gin.Context) {
	var user User
	c.ShouldBindJSON(&user)

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"username": user.Username,
		"email":    user.Email,
	})

	tokenString, _ := token.SignedString(jwtSecret)
	c.JSON(200, gin.H{"username": user.Username, "token": tokenString})
}

func main() {
	r := gin.Default()
	r.Use(authMiddleware())

	r.POST("/signup", signup)
	r.GET("/files", getFiles)
	r.POST("/share-file", shareFile)
	r.POST("/create-file", createFile)

	r.Run(":8000")
}